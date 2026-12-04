use std::collections::HashSet;

use crate::{
    CONFIG,
    api::{ApiResult, EmptyResult, core::log_event, core::organizations::CollectionData},
    auth::ClientIp,
    db::DbConn,
    db::models::{
        Collection, CollectionUser, CustomPermission, Device, EventType, Group, GroupId, GroupUser, Membership,
        MembershipId, MembershipStatus, MembershipType, OrgPolicy, Organization, OrganizationId, User, UserId,
    },
    mail,
};

#[allow(clippy::too_many_arguments)]
pub async fn invite(
    act_user_id: &UserId,
    device: &Device,
    ip: &ClientIp,
    org: &Organization,
    user: &User,
    membership_type: MembershipType,
    groups: &Vec<GroupId>,
    access_all: bool,
    custom_permissions: Option<&HashSet<CustomPermission>>,
    collections: &Vec<CollectionData>,
    invited_by_email: String,
    auto: bool,
    conn: &DbConn,
) -> ApiResult<Membership> {
    // automatically accept existing users if mail is disabled or config is set
    let membership_status = if !user.password_hash.is_empty()
        && (!CONFIG.mail_enabled() || (CONFIG.sso_enabled() && CONFIG.organization_invite_auto_accept()))
    {
        MembershipStatus::Accepted
    } else {
        MembershipStatus::Invited
    };

    let mut new_member = Membership::new(user.uuid.clone(), org.uuid.clone(), Some(invited_by_email.clone()));
    new_member.access_all = access_all;
    if let Some(permissions) = &custom_permissions {
        new_member.set_custom_permissions(permissions);
    }
    new_member.atype = membership_type as i32;
    new_member.status = membership_status.clone() as i32;

    // If no accessAll, add the collections received
    if !access_all {
        for col in collections {
            match Collection::find_by_uuid_and_org(&col.id, &org.uuid, conn).await {
                None => err!("Collection not found in Organization"),
                Some(collection) => {
                    CollectionUser::save(
                        &user.uuid,
                        &collection.uuid,
                        col.read_only,
                        col.hide_passwords,
                        col.manage,
                        conn,
                    )
                    .await?;
                }
            }
        }
    }

    new_member.save(conn).await?;

    for group_id in groups {
        if Group::find_by_uuid_and_org(group_id, &org.uuid, conn).await.is_none() {
            err!("Group not found in Organization")
        }
        let group_entry = GroupUser::new(group_id.clone(), new_member.uuid.clone());
        group_entry.save(conn).await?;
    }

    log_event(EventType::OrganizationUserInvited, &new_member.uuid, &org.uuid, act_user_id, device.atype, &ip.ip, conn)
        .await;

    if CONFIG.mail_enabled() {
        match membership_status {
            MembershipStatus::Invited if auto && CONFIG.organization_invite_auto_accept() => (),
            MembershipStatus::Invited => {
                if let Err(e) = mail::send_invite(
                    user,
                    org.uuid.clone(),
                    new_member.uuid.clone(),
                    &org.name,
                    new_member.invited_by_email.clone(),
                )
                .await
                {
                    new_member.delete(conn).await?;
                    err!(format!("Error sending invite: {e:?} "));
                }
            }
            MembershipStatus::Accepted => {
                mail::send_enrolled(&user.email, &org.name).await?;
                if auto && user.private_key.is_some() {
                    mail::send_invite_accepted(&user.email, &invited_by_email, &org.name).await?;
                }
            }
            MembershipStatus::Revoked | MembershipStatus::Confirmed => (),
        }
    }

    Ok(new_member)
}

pub async fn revoke_member(
    act_user_id: &UserId,
    device: &Device,
    ip: &ClientIp,
    mut member: Membership,
    conn: &DbConn,
) -> EmptyResult {
    if member.atype == MembershipType::Owner
        && Membership::count_confirmed_by_org_and_type(&member.org_uuid, MembershipType::Owner, conn).await <= 1
    {
        err!(format!("Organization must have at least one confirmed owner, cannot revoke membership ({})", member.uuid))
    }

    member.revoke();
    member.save(conn).await?;

    log_event(
        EventType::OrganizationUserRevoked,
        &member.uuid,
        &member.org_uuid,
        act_user_id,
        device.atype,
        &ip.ip,
        conn,
    )
    .await;

    Ok(())
}

pub async fn restore_member(
    act_user_id: &UserId,
    device: &Device,
    ip: &ClientIp,
    member: &mut Membership,
    default_collection_name: Option<&str>,
    conn: &DbConn,
) -> EmptyResult {
    member.restore();
    OrgPolicy::check_user_allowed(member, "restore this user", conn).await?;
    member.save(conn).await?;

    log_event(
        EventType::OrganizationUserRestored,
        &member.uuid,
        &member.org_uuid,
        act_user_id,
        device.atype,
        &ip.ip,
        conn,
    )
    .await;

    // Only once the restore is stored, like upstream, see `confirm_invite_impl()`
    Collection::create_default_user_collection(member, default_collection_name, conn).await?;

    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn set_membership_type(
    act_user_id: &UserId,
    device: &Device,
    ip: &ClientIp,
    member: &mut Membership,
    new_type: MembershipType,
    access_all: bool,
    custom_permissions: Option<HashSet<CustomPermission>>,
    posted_collections: Vec<CollectionData>,
    default_user_collection_name: Option<&str>,
    groups: Vec<GroupId>,
    conn: &DbConn,
) -> EmptyResult {
    if member.atype == MembershipType::Owner
        && new_type != MembershipType::Owner
        && member.status == MembershipStatus::Confirmed as i32
    {
        // Removing owner permission, check that there is at least one other confirmed owner
        if Membership::count_confirmed_by_org_and_type(&member.org_uuid, MembershipType::Owner, conn).await <= 1 {
            err!("Can't delete the last owner")
        }
    }

    // Upstream creates the My Items collection of a member demoted from Owner or Admin
    let demoted = member.atype >= MembershipType::Admin && new_type < MembershipType::Admin;
    member.set_type(new_type);
    member.access_all = access_all;
    if let Some(permissions) = custom_permissions.as_ref().filter(|_| new_type == MembershipType::Custom) {
        member.set_custom_permissions(permissions);
    }

    // This check is also done at accept_invite, _confirm_invite, _activate_member, edit_member, admin::update_membership_type
    OrgPolicy::check_user_allowed(member, "modify", conn).await?;

    // Delete all the odd collections, but keep the member's My Items
    CollectionUser::delete_all_but_my_items_by_user_and_org(&member.user_uuid, &member.org_uuid, conn).await?;

    // If no accessAll, add the collections received
    if !access_all {
        for col in posted_collections {
            CollectionUser::save(&member.user_uuid, &col.id, col.read_only, col.hide_passwords, col.manage, conn)
                .await?;
        }
    }

    GroupUser::delete_all_by_member(&member.uuid, conn).await?;

    for group_id in groups {
        if Group::find_by_uuid_and_org(&group_id, &member.org_uuid, conn).await.is_none() {
            err!("Group not found in Organization")
        }
        let group_entry = GroupUser::new(group_id, member.uuid.clone());
        group_entry.save(conn).await?;
    }

    log_event(
        EventType::OrganizationUserUpdated,
        &member.uuid,
        &member.org_uuid,
        act_user_id,
        device.atype,
        &ip.ip,
        conn,
    )
    .await;

    member.save(conn).await?;

    // Only once the demotion is stored, like upstream, see `confirm_invite_impl()`
    if demoted {
        Collection::create_default_user_collection(member, default_user_collection_name, conn).await?;
    }

    Ok(())
}

pub async fn add_group_user(
    act_user_id: &UserId,
    device: &Device,
    ip: &ClientIp,
    org_id: &OrganizationId,
    member_uuid: MembershipId,
    group_id: &GroupId,
    conn: &DbConn,
) -> EmptyResult {
    let user_entry = GroupUser::new(group_id.clone(), member_uuid);
    user_entry.save(conn).await?;

    log_event(EventType::OrganizationUserUpdatedGroups, group_id, org_id, act_user_id, device.atype, &ip.ip, conn)
        .await;

    Ok(())
}

pub async fn delete_group_user(
    act_user_id: &UserId,
    device: &Device,
    ip: &ClientIp,
    org_id: &OrganizationId,
    member_uuid: &MembershipId,
    group_id: &GroupId,
    conn: &DbConn,
) -> EmptyResult {
    GroupUser::delete_by_group_and_member(group_id, member_uuid, conn).await?;

    log_event(EventType::OrganizationUserUpdatedGroups, group_id, org_id, act_user_id, device.atype, &ip.ip, conn)
        .await;

    Ok(())
}
