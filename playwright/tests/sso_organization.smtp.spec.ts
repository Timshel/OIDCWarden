import { test, expect, type TestInfo } from '@playwright/test';
import { MailDev } from 'maildev';

import * as utils from "../global-utils";
import * as orgs from './setups/orgs';
import { enrollment, keycloak, landing, logNewUser, logUser } from './setups/sso';

let users = utils.loadEnv();

let mailServer, mail1Buffer, mail2Buffer, mail3Buffer, mail4Buffer;

test.beforeAll('Setup', async ({ browser }, testInfo: TestInfo) => {
    mailServer = new MailDev({
        port: process.env.MAILDEV_SMTP_PORT,
        web: { port: process.env.MAILDEV_HTTP_PORT },
    })

    await mailServer.listen();

    await utils.startVault(browser, testInfo, {
        SMTP_HOST: process.env.MAILDEV_HOST,
        SMTP_FROM: process.env.PW_SMTP_FROM,
        SSO_ENABLED: true,
        SSO_ONLY: true,
    });

    mail1Buffer = mailServer.buffer(users.user1.email);
    mail2Buffer = mailServer.buffer(users.user2.email);
    mail3Buffer = mailServer.buffer(users.user3.email);
    mail4Buffer = mailServer.buffer(users.user4.email);
});

test.afterAll('Teardown', async ({}) => {
    utils.stopVault();
    [mail1Buffer, mail2Buffer, mail3Buffer, mail4Buffer, mailServer].map((m) => m?.close());
});

test('Create user3', async ({ page }) => {
    await logNewUser(test, page, users.user3, { mailBuffer: mail3Buffer });
});

test('Invite users', async ({ page }) => {
    await logNewUser(test, page, users.user1, { mailBuffer: mail1Buffer });

    await orgs.create(test, page, '/Test');
    await orgs.members(test, page, '/Test');
    await orgs.invite(test, page, '/Test', users.user2.email);
    await orgs.invite(test, page, '/Test', users.user3.email);
    await orgs.invite(test, page, '/Test', users.user4.email);
});

test('invited with new account', async ({ page }) => {
    const link = await test.step('Extract email link', async () => {
        const invited = await mail2Buffer.expect((m) => m.subject === "Join /Test");
        await page.setContent(invited.html);
        return await page.getByTestId("invite").getAttribute("href");
    });

    await test.step('Redirect to Keycloak', async () => {
        await page.goto(link);
    });

    await keycloak(test, page, users.user2);

    await enrollment(test, page, users.user2);

    await test.step('Default vault page', async () => {
        await expect(page).toHaveTitle('Vaults | OIDCWarden Web');

        await utils.checkNotification(page, 'Account successfully created!');
        await utils.checkNotification(page, 'Invitation accepted');
    });

    await test.step('Check mails', async () => {
        await mail2Buffer.expect((m) => m.subject.includes("New Device Logged"));
        await mail1Buffer.expect((m) => m.subject === "Invitation to /Test accepted");
    });
});

test('Default enrollment', async ({ page }) => {
    await landing(test, page, users.user4);
    await keycloak(test, page, users.user4);

    await enrollment(test, page, users.user4);

    await test.step('Default vault page', async () => {
        await expect(page).toHaveTitle('Vaults | OIDCWarden Web');

        await utils.checkNotification(page, 'Account successfully created!');
        await utils.checkNotification(page, 'Invitation accepted');
    });

    await test.step('Check mails', async () => {
        await mail4Buffer.expect((m) => m.subject.includes("New Device Logged"));
        await mail1Buffer.expect((m) => m.subject === "Invitation to /Test accepted");
    });
});

test('invited with existing account', async ({ page }) => {
    const link = await test.step('Extract email link', async () => {
        const invited = await mail3Buffer.expect((m) => m.subject === "Join /Test");
        await page.setContent(invited.html);
        return await page.getByTestId("invite").getAttribute("href");
    });

    await test.step('Redirect to Keycloak', async () => {
        await page.goto(link);
    });

    await keycloak(test, page, users.user3);

    await test.step('Unlock vault', async () => {
        await expect(page).toHaveTitle('OIDCWarden Web');
        await page.getByLabel('Master password').fill(users.user3.password);
        await page.getByRole('button', { name: 'Unlock' }).click();
    });

    await test.step('Default vault page', async () => {
        await expect(page).toHaveTitle(/Vaults/);
        await utils.checkNotification(page, 'Successfully accepted your invitation');
    });

    await test.step('Check mails', async () => {
        await mail3Buffer.expect((m) => m.subject.includes("New Device Logged"));
        await mail1Buffer.expect((m) => m.subject === "Invitation to /Test accepted");
    });
});
