package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.auth.magic.continuation.MagicLinkContinuationApproval.DECISION_APPROVE;
import static io.phasetwo.keycloak.magic.auth.magic.continuation.MagicLinkContinuationApproval.DECISION_DECLINE;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.AUTH_SESSION_ID;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_APPROVAL_KEY;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_LAST_POLLED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_STATE;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_CONFIRMED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_DECLINED;

import io.phasetwo.keycloak.magic.auth.model.MagicLinkContinuationBean;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.FormParam;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.resource.RealmResourceProvider;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.sessions.RootAuthenticationSessionModel;

/**
 * Provides REST endpoint to poll magic link continuation status
 *
 * <p>This endpoint is used during the authentication flow and must be accessible without
 * authentication.
 */
@JBossLog
@Path("")
public class MagicLinkContinuationStatusProvider implements RealmResourceProvider {
  public static final String AUTH_NOTE_STATE = "MLC_STATE";
  public static final String STATE_PENDING = "pending";
  public static final String STATE_CONFIRMED = "confirmed";
  public static final String STATE_EXPIRED = "expired";

  private final KeycloakSession session;

  public MagicLinkContinuationStatusProvider(KeycloakSession session) {
    this.session = session;
  }

  @Override
  public Object getResource() {
    // Return this provider directly - no authentication required
    // Security is provided by the authentication session cookie
    return this;
  }

  @Override
  public void close() {}

  @GET
  @Path("{sessionId}/{tabId}/status")
  @Produces(MediaType.APPLICATION_JSON)
  public Response status(
      @PathParam("sessionId") String sessionId, @PathParam("tabId") String tabId) {
    log.debugf("[MLC] Polling status for sessionId: %s, tabId: %s", sessionId, tabId);

    // This endpoint must be accessible during the authentication flow
    // We use sessionId from URL because the magic link is clicked from a different device
    RealmModel realm = session.getContext().getRealm();
    AuthenticationSessionModel authSession = findAuthSessionByIds(realm, sessionId, tabId);

    if (authSession == null) {
      log.debugf(
          "[MLC] Auth session not found (likely consumed), returning 404 for tabId: %s", tabId);
      return Response.status(Response.Status.NOT_FOUND)
          .entity(Map.of("error", "Session not found or already consumed"))
          .build();
    }

    // heartbeat: record that the polling (original) tab is still alive, so the link handler can
    // distinguish an active tab from an abandoned one before confirming the login.
    authSession.setAuthNote(MLC_LAST_POLLED, String.valueOf(Time.currentTimeSeconds()));

    String note = authSession.getAuthNote(AUTH_NOTE_STATE);
    String sessionConfirmed = authSession.getAuthNote("SESSION_CONFIRMED");
    String state = (note == null) ? STATE_PENDING : note;

    long now = Instant.now().getEpochSecond();
    String expStr = authSession.getClientNote("auth_session_exp");
    long exp = (expStr != null) ? parseLongSafe(expStr, now) : now;
    long expiresIn = Math.max(0, exp - now);

    log.debugf(
        "[MLC] Auth session found - tabId: %s, MLC_STATE: %s, SESSION_CONFIRMED: %s, state: %s, expiresIn: %d",
        tabId, note, sessionConfirmed, state, expiresIn);

    Map<String, Object> response = Map.of("state", state, "expires_in", expiresIn);
    log.debugf("[MLC] Returning response: %s", response);
    return Response.ok(response).build();
  }

  /**
   * Approve or Decline from the approval page ({@code email-approval.ftl}). Only a POST carrying the
   * key stored when the page was shown can decide, and only once, while the login is still pending
   * and its original tab still open.
   */
  @POST
  @Path("{sessionId}/{tabId}/decision")
  @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
  @Produces(MediaType.TEXT_HTML)
  public Response decision(
      @PathParam("sessionId") String sessionId,
      @PathParam("tabId") String tabId,
      @FormParam("key") String key,
      @FormParam("decision") String decision) {
    RealmModel realm = session.getContext().getRealm();
    AuthenticationSessionModel authSession = findAuthSessionByIds(realm, sessionId, tabId);
    if (authSession != null) {
      // Render with the login's client, so the page gets that client's theme and branding.
      session.getContext().setClient(authSession.getClient());
    }
    LoginFormsProvider forms =
        session.getProvider(LoginFormsProvider.class).setActionUri(URI.create("#"));

    if (authSession == null
        || !keyMatches(authSession.getAuthNote(MLC_APPROVAL_KEY), key)
        || !STATE_PENDING.equals(authSession.getAuthNote(AUTH_NOTE_STATE))
        || !MagicLinkContinuationLinkActionTokenHandler.originalTabActive(authSession)
        || !(DECISION_APPROVE.equals(decision) || DECISION_DECLINE.equals(decision))) {
      log.debugf("[MLC] Rejected approval decision for tabId: %s", tabId);
      return forms.createForm("email-confirmation-error.ftl");
    }
    authSession.removeAuthNote(MLC_APPROVAL_KEY);

    if (DECISION_APPROVE.equals(decision)) {
      log.debugf("[MLC] Login approved for tabId: %s", tabId);
      authSession.setAuthNote(SESSION_CONFIRMED, "true");
      authSession.setAuthNote(MLC_STATE, STATE_CONFIRMED);
      boolean sameBrowser =
          MagicLinkContinuationLinkActionTokenHandler.isSameBrowser(
              session,
              session
                  .getContext()
                  .getHttpRequest()
                  .getHttpHeaders()
                  .getCookies()
                  .get(AUTH_SESSION_ID),
              sessionId);
      return forms
          .setAttribute(
              "magicLinkContinuation",
              new MagicLinkContinuationBean(sameBrowser, authSession.getRedirectUri()))
          .createForm("email-confirmation.ftl");
    }

    log.debugf("[MLC] Login declined for tabId: %s", tabId);
    authSession.setAuthNote(MLC_STATE, STATE_DECLINED);
    new EventBuilder(realm, session, session.getContext().getConnection())
        .event(EventType.LOGIN_ERROR)
        .client(authSession.getClient())
        .detail(
            Details.USERNAME,
            authSession.getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME))
        .error("magic_link_declined");
    return forms
        .setAttribute("approval", Map.of("declined", true))
        .createForm("email-approval.ftl");
  }

  private static boolean keyMatches(String expected, String actual) {
    return expected != null
        && actual != null
        && MessageDigest.isEqual(
            expected.getBytes(StandardCharsets.UTF_8), actual.getBytes(StandardCharsets.UTF_8));
  }

  private AuthenticationSessionModel findAuthSessionByIds(
      RealmModel realm, String sessionId, String tabId) {
    // Find the auth session by sessionId (not by cookie, since magic link can be clicked from
    // different device)
    RootAuthenticationSessionModel root =
        session.authenticationSessions().getRootAuthenticationSession(realm, sessionId);
    if (root == null) {
      log.warnf("[MLC] No root authentication session found for sessionId: %s", sessionId);
      return null;
    }

    log.debugf(
        "[MLC] Found root session, searching for tabId %s in %d auth sessions",
        tabId, root.getAuthenticationSessions().size());

    for (String key : root.getAuthenticationSessions().keySet()) {
      AuthenticationSessionModel s = root.getAuthenticationSessions().get(key);
      log.debugf("[MLC] Checking auth session with tabId: %s", s.getTabId());
      if (tabId.equals(s.getTabId())) {
        log.debugf("[MLC] Found matching auth session for tabId: %s", tabId);
        return s;
      }
    }
    log.warnf("[MLC] No auth session found with tabId: %s in sessionId: %s", tabId, sessionId);
    return null;
  }

  private long parseLongSafe(String s, long fallback) {
    try {
      return Long.parseLong(s);
    } catch (Exception e) {
      return fallback;
    }
  }
}
