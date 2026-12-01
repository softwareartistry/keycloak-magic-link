package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_LAST_POLLED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_LIVENESS_THRESHOLD_SECONDS;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_STATE;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_CONFIRMED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_CONFIRMED;

import io.phasetwo.keycloak.magic.auth.model.MagicLinkContinuationBean;
import io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants;
import jakarta.ws.rs.core.Cookie;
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
import org.keycloak.services.managers.AuthenticationSessionManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.AuthenticationSessionProvider;
import org.keycloak.sessions.RootAuthenticationSessionModel;
import org.keycloak.sessions.StickySessionEncoderProvider;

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
        log.debugf(
            "[MLC] Magic link clicked! Setting SESSION_CONFIRMED and MLC_STATE=confirmed for tabId: %s",
            token.getTabId());
        authenticationFlowSession.setAuthNote(SESSION_CONFIRMED, "true");
        // Set MLC_STATE to confirmed for polling endpoint
        authenticationFlowSession.setAuthNote(MLC_STATE, STATE_CONFIRMED);
        log.debugf(
            "[MLC] State set. SESSION_CONFIRMED=%s, MLC_STATE=%s",
            authenticationFlowSession.getAuthNote(SESSION_CONFIRMED),
            authenticationFlowSession.getAuthNote(MLC_STATE));
        Cookie cookie =
            session
                .getContext()
                .getHttpRequest()
                .getHttpHeaders()
                .getCookies()
                .get(MagicLinkConstants.AUTH_SESSION_ID);

        boolean sameBrowser = isSameBrowser(session, cookie, token.getSessionId());
        MagicLinkContinuationBean magicLinkContinuationBean =
            new MagicLinkContinuationBean(sameBrowser, token.getRedirectUri());
        tokenContext.getEvent().success();

        return loginFormsProvider
            .setActionUri(URI.create("#"))
            .setAttribute("magicLinkContinuation", magicLinkContinuationBean)
            .createForm("email-confirmation.ftl");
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

  /**
   * The AUTH_SESSION_ID cookie does not carry the raw authentication session id. Keycloak signs the
   * id, base64-encodes it, and may append a sticky-session route. Decode the cookie the same way
   * Keycloak does before comparing it with the id carried by the token.
   */
  private static boolean isSameBrowser(
      KeycloakSession session, Cookie cookie, String tokenSessionId) {
    if (cookie == null || tokenSessionId == null) {
      return false;
    }
    String encodedSessionId =
        session
            .getProvider(StickySessionEncoderProvider.class)
            .decodeSessionIdAndRoute(cookie.getValue())
            .sessionId();
    String cookieSessionId =
        new AuthenticationSessionManager(session)
            .decodeBase64AndValidateSignature(encodedSessionId);
    return tokenSessionId.equals(cookieSessionId);
  }
}
