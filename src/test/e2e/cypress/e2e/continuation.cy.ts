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

describe('Magic link continuation approval page', () => {
    const email = 'testuser@phasetwo.io';

    beforeEach(() => {
        // Let the fixture's 5s per-user send cooldown from the previous test pass
        cy.wait(5000);
        cy.request('DELETE', mailhogBaseUrl + '/api/v1/messages');
        cy.intercept('GET', '**/magic-link-continuation/*/*/status').as('status');
    });

    it('opening the link changes nothing; Approve signs the waiting tab in', () => {
        // Cloudflare adds these in front of Keycloak; the page shows them as the location
        cy.intercept('POST', '**/login-actions/authenticate*', (req) => {
            req.headers['cf-ipcountry'] = 'IN';
            req.headers['cf-ipcity'] = 'Mumbai';
        });
        startLogin(email);
        cy.wait('@status').then(({request}) => {
            openApprovalPage(email).then(({doc, action, key}) => {
                expect(doc.querySelector('#mla-location').textContent).to.equal('Mumbai, India');
                expect(doc.querySelector('#mla-ip').textContent.trim()).to.not.be.empty;
                expect(doc.querySelector('#mla-app').textContent.trim()).to.not.be.empty;
                expect(doc.querySelector('#mla-time')).to.not.equal(null);
                // A scanner opening the link must not approve the login
                cy.request(request.url).its('body.state').should('equal', 'pending');

                decide(action, key, 'approve').its('body')
                    .should('contain', 'Authentication session confirmed');
            });
        });
        cy.contains('Personal', {timeout: 15000});
    });

    it('Decline stops the waiting tab, and the page cannot be used again', () => {
        startLogin(email);
        openApprovalPage(email).then(({doc, action, key}) => {
            // No Cloudflare headers, so no location line
            expect(doc.querySelector('#mla-location')).to.equal(null);

            decide(action, key, 'decline').its('body').should('contain', 'Nobody was signed in');
            cy.get('#mlc-status', {timeout: 10000}).should('contain.text', 'declined');

            decide(action, key, 'approve').its('body')
                .should('contain', 'Authentication session expired');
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

function openApprovalPage(email: string) {
    return waitForMail(email, 'Log in to Test Realm Display Name', 'continuation email')
        .then((mail) => cy.request(extractLoginLink(mail.Content.Body)))
        .then(({body}) => {
            const doc = new DOMParser().parseFromString(body, 'text/html');
            const form = doc.querySelector<HTMLFormElement>('#mla-form');
            expect(form, 'approval form').to.not.equal(null);
            return {
                doc,
                action: form.getAttribute('action'),
                key: doc.querySelector<HTMLInputElement>('input[name="key"]').value,
            };
        });
}

function decide(action: string, key: string, decision: string) {
    return cy.request({method: 'POST', url: action, form: true, body: {key, decision}});
}

function checkWaitingPage() {
    cy.get('#mlc-status').should('contain.text', 'Waiting for confirmation');
    cy.get('#kc-attempted-username').should('have.text', 'Sign in to your account');
    cy.get('#mlc-exp', {timeout: 15000}).should('contain.text', 'Expires in');
    cy.contains('Resend').should('not.exist');
    cy.get('body').should('not.contain.text', 'existing-user');
}
