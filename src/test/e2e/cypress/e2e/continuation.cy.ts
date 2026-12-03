import {mailhogBaseUrl, testRealmLoginUri} from '../fixtures/uri';
import {extractLoginLink, waitForMail} from '../support/mailhog';

describe('Magic link continuation waiting page', () => {
    for (const [email, expectedMessages] of [
        ['testuser@phasetwo.io', 1],
        ['nonexistent@phasetwo.io', 0],
    ] as const) {
        it(`shows the same pending UI for ${email}`, () => {
            cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');
            cy.intercept('GET', '**/magic-link-continuation/*/*/status').as('status');
            cy.visit(testRealmLoginUri);
            cy.get('#username').type(email);
            cy.get('#kc-login').click();

            checkWaitingPage();
            cy.wait('@status').then(({response}) => {
                expect(response.statusCode).to.equal(200);
                expect(response.body.state).to.equal('pending');
                expect(response.body.expires_in).to.be.within(1, 600);
            });
            cy.reload();
            checkWaitingPage();
            cy.wait('@status').then(({response}) => {
                expect(response.body.state).to.equal('pending');
                expect(response.body.expires_in).to.be.within(1, 600);
            });
            cy.request(mailhogBaseUrl + '/api/v2/messages').then(({body}) => {
                expect(body.total).to.equal(expectedMessages);
            });
        });
    }
});

describe('Magic link continuation sign-in code', () => {
    const email = 'testuser@phasetwo.io';

    beforeEach(() => {
        // Let the fixture's 5s per-user send cooldown from the previous test pass
        cy.wait(5000);
        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');
        cy.intercept('GET', '**/magic-link-continuation/*/*/status').as('status');
    });

    it('the link shows a code and changes nothing; typing it signs the waiting tab in', () => {
        // Cloudflare adds these in front of Keycloak; the page shows them as the location
        cy.intercept('POST', '**/login-actions/authenticate*', (req) => {
            req.headers['cf-ipcountry'] = 'IN';
            req.headers['cf-ipcity'] = 'Mumbai';
        });
        startLogin(email);
        cy.wait('@status').then(({request}) => {
            openCodePage(email).then(({doc, code, link}) => {
                expect(doc.querySelector('#mla-location').textContent).to.equal('Mumbai, India');
                expect(doc.querySelector('#mla-ip').textContent.trim()).to.not.be.empty;
                expect(doc.querySelector('#mla-app').textContent.trim()).to.not.be.empty;
                expect(doc.querySelector('#mla-time')).to.not.equal(null);
                // A scanner opening the link must not sign anyone in
                cy.request(request.url).its('body.state').should('equal', 'pending');
                // Opening the link again shows the same code
                cy.request(link).its('body').should('contain', code);

                cy.get('#mlc-code').type(code);
                cy.get('#mlc-code-submit').click();
            });
        });
        cy.contains('Personal', {timeout: 15000});
    });

    it('rejects a wrong code, and starts over after five', () => {
        startLogin(email);
        openCodePage(email).then(({doc, code, link}) => {
            // No Cloudflare headers, so no location line
            expect(doc.querySelector('#mla-location')).to.equal(null);
            const wrong = ((Number(code) + 1) % 1000000).toString().padStart(6, '0');

            for (let i = 1; i < 5; i++) {
                cy.get('#mlc-code').type(wrong);
                cy.get('#mlc-code-submit').click();
                cy.get('#mlc-code-error').should('contain.text', 'incorrect');
            }
            cy.get('#mlc-code').type(wrong);
            cy.get('#mlc-code-submit').click();
            cy.contains('Too many incorrect codes');
            cy.get('#username').should('exist');
            // The old code is gone with the login it belonged to
            cy.request(link).its('body').should('contain', 'Authentication session expired');
        });
        cy.url().should('not.contain', '/account');
    });
});

function startLogin(email: string) {
    cy.visit(testRealmLoginUri);
    cy.get('#username').type(email);
    cy.get('#kc-login').click();
    cy.get('#mlc-status').should('contain.text', 'Waiting for confirmation');
}

function openCodePage(email: string) {
    return waitForMail(email, 'Log in to Test Realm Display Name', 'continuation email')
        .then((mail) => {
            const link = extractLoginLink(mail.Content.Body);
            return cy.request(link).then(({body}) => {
                const doc = new DOMParser().parseFromString(body, 'text/html');
                const code = doc.querySelector('#mla-code')?.textContent.trim();
                expect(code, 'sign-in code').to.match(/^[0-9]{6}$/);
                return {doc, code, link};
            });
        });
}

function checkWaitingPage() {
    cy.get('#mlc-status').should('contain.text', 'Waiting for confirmation');
    cy.get('#kc-attempted-username').should('have.text', 'Sign in to your account');
    cy.get('#mlc-exp', {timeout: 15000}).should('contain.text', 'Expires in');
    cy.contains('Resend').should('not.exist');
    cy.get('body').should('not.contain.text', 'existing-user');
}
