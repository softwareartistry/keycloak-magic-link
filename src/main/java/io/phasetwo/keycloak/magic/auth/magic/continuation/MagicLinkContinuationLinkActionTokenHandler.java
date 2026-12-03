package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_LAST_POLLED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_LIVENESS_THRESHOLD_SECONDS;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_STATE;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_PENDING;

import jakarta.ws.rs.core.Response;
import java.net.URI;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.actiontoken.AbstractActionTokenHandler;
import org.keycloak.authentication.actiontoken.ActionTokenContext;
import org.keycloak.common.util.Time;
import org.keycloak.events.Errors;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.AuthenticationSessionProvider;
import org.keycloak.sessions.RootAuthenticationSessionModel;

/** Handles the magic link continuation action token */
@JBossLog
public class MagicLinkContinuationLinkActionTokenHandler
    extends AbstractActionTokenHandler<MagicLinkContinuationActionToken> {

  public MagicLinkContinuationLinkActionTokenHandler() {
    super(
        MagicLinkContinuationActionToken.TOKEN_TYPE,
        MagicLinkContinuationActionToken.class,
        Messages.INVALID_REQUEST,
        EventType.EXECUTE_ACTION_TOKEN,
        Errors.INVALID_REQUEST);
  }

  @Override
  public Response handleToken(
      MagicLinkContinuationActionToken token,
      ActionTokenContext<MagicLinkContinuationActionToken> tokenContext) {
    log.debugf("HandleToken for iss:%s, user:%s", token.getIssuedFor(), token.getUserId());
    UserModel user = tokenContext.getAuthenticationSession().getAuthenticatedUser();

    final AuthenticationSessionModel authSession = tokenContext.getAuthenticationSession();
    final ClientModel client = authSession.getClient();

    user.setEmailVerified(true);
    KeycloakSession session = tokenContext.getSession();
    AuthenticationSessionProvider provider = session.authenticationSessions();
    RootAuthenticationSessionModel rootAuthenticationSession =
        provider.getRootAuthenticationSession(tokenContext.getRealm(), token.getSessionId());
    LoginFormsProvider loginFormsProvider = session.getProvider(LoginFormsProvider.class);

    if (rootAuthenticationSession != null) {
      AuthenticationSessionModel authenticationFlowSession =
          rootAuthenticationSession.getAuthenticationSession(client, token.getTabId());
      if (authenticationFlowSession != null) {
        if (!originalTabActive(authenticationFlowSession)) {
          log.debugf(
              "[MLC] Original login tab appears abandoned (last poll stale/absent) for tabId: %s;"
                  + " showing 'no longer valid' instead of confirming.",
              token.getTabId());
          tokenContext.getEvent().error("magic_link_continuation_tab_abandoned");
          return loginFormsProvider
              .setActionUri(URI.create("#"))
              .createForm("email-confirmation-error.ftl");
        }
        if (!STATE_PENDING.equals(authenticationFlowSession.getAuthNote(MLC_STATE))) {
          // Already signed in or expired: there is no login left to finish.
          tokenContext.getEvent().error("magic_link_continuation_not_pending");
          return loginFormsProvider
              .setActionUri(URI.create("#"))
              .createForm("email-confirmation-error.ftl");
        }
        // Opening the link only shows the sign-in code. Email link scanners open links too, so
        // confirming here would let them sign users in; the login finishes when the code is typed
        // on the waiting page (MagicLinkContinuationAuthenticator#action).
        String code = MagicLinkContinuationApproval.code(authenticationFlowSession);
        log.debugf("[MLC] Magic link opened, showing sign-in code for tabId: %s", token.getTabId());
        tokenContext.getEvent().success();
        return loginFormsProvider
            .setActionUri(URI.create("#"))
            .setAttribute(
                "approval",
                MagicLinkContinuationApproval.pageAttributes(authenticationFlowSession, code))
            .createForm("email-approval.ftl");
      }
    }

    tokenContext.getEvent().error("Expired magic link continuation session!");
    return loginFormsProvider
        .setActionUri(URI.create("#"))
        .createForm("email-confirmation-error.ftl");
  }

  @Override
  public AuthenticationSessionModel startFreshAuthenticationSession(
      MagicLinkContinuationActionToken token,
      ActionTokenContext<MagicLinkContinuationActionToken> tokenContext) {
    log.debugf("startFreshAuthenticationSession %s", token.getIssuedFor());

    ClientModel client =
        tokenContext
            .getSession()
            .clients()
            .getClientByClientId(tokenContext.getRealm(), token.getIssuedFor());
    AuthenticationSessionProvider provider = tokenContext.getSession().authenticationSessions();
    RootAuthenticationSessionModel rootAuthenticationSession =
        provider.getRootAuthenticationSession(tokenContext.getRealm(), token.getSessionId());
    if (rootAuthenticationSession == null) {
      AuthenticationSessionModel authSession =
          tokenContext.createAuthenticationSessionForClient(token.getIssuedFor());
      authSession.setAuthNote(AuthenticationManager.INVALIDATE_ACTION_TOKEN, "true");
      return authSession;
    }

    AuthenticationSessionModel existingAuthSession =
        rootAuthenticationSession.getAuthenticationSession(client, token.getTabId());
    if (existingAuthSession != null) {
      log.debugf("[MLC] Reusing existing auth session for tabId: %s", token.getTabId());
      return existingAuthSession;
    }

    log.debugf("[MLC] Creating new auth session for tabId: %s", token.getTabId());
    AuthenticationSessionModel authSession =
        rootAuthenticationSession.createAuthenticationSession(client);
    return authSession;
  }

  /**
   * Returns true if the original (polling) tab stamped a heartbeat within the liveness window.
   * Closing the tab does not remove the server-side auth session, so we cannot detect it directly;
   * instead we rely on the fact that polling stops when the tab is gone, leaving the heartbeat
   * stale. This lets us show "no longer valid" rather than confirming a login nothing will finish.
   */
  private static boolean originalTabActive(AuthenticationSessionModel authSession) {
    String lastPolled = authSession.getAuthNote(MLC_LAST_POLLED);
    if (lastPolled == null) {
      return false;
    }
    try {
      long ageSeconds = Time.currentTimeSeconds() - Long.parseLong(lastPolled);
      return ageSeconds <= MLC_LIVENESS_THRESHOLD_SECONDS;
    } catch (NumberFormatException e) {
      return false;
    }
  }
}
