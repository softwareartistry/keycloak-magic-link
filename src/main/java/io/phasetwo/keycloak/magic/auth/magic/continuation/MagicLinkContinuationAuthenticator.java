package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.MagicLink.CREATE_NONEXISTENT_USER_CONFIG_PROPERTY;
import static io.phasetwo.keycloak.magic.MagicLink.MAGIC_LINK;
import static io.phasetwo.keycloak.magic.auth.util.Authenticators.is;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.AUTH_SESSION_EXP;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_CODE;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_CODE_ATTEMPTS;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_CODE_MAX_ATTEMPTS;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_LAST_POLLED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_STATE;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_CONFIRMED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_EXPIRATION;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.SESSION_INITIATED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_CONFIRMED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_EXPIRED;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.STATE_PENDING;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.TIMEOUT;
import static org.keycloak.services.validation.Validation.FIELD_USERNAME;

import io.phasetwo.keycloak.magic.MagicLink;
import io.phasetwo.keycloak.magic.auth.util.EmailDispatch;
import io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.ZonedDateTime;
import java.util.Map;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.AuthenticationFlowError;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordForm;
import org.keycloak.common.util.Time;
import org.keycloak.events.Details;
import org.keycloak.events.Errors;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.UserModel;
import org.keycloak.services.managers.AuthenticationManager;
import org.keycloak.services.messages.Messages;
import org.keycloak.utils.StringUtil;

@JBossLog
public class MagicLinkContinuationAuthenticator extends UsernamePasswordForm {

  /** Form field the waiting page posts the sign-in code in. */
  private static final String FIELD_CODE = "code";

  @Override
  public void authenticate(AuthenticationFlowContext context) {
    log.debug("MagicLinkContinuationAuthenticator.authenticate");

    if (sessionExpired(context)) {
      // The continuation window elapsed. Clear the (server-side) continuation state so the user can
      // immediately retry in the SAME tab, instead of being stuck re-hitting this expired branch on
      // every re-entry (previously only a brand-new tab/session could escape it).
      resetContinuationState(context);

      context.getEvent().error(Errors.SESSION_EXPIRED);
      Response challengeResponse =
          challenge(context, Messages.EXPIRED_ACTION_TOKEN_NO_SESSION, FIELD_USERNAME);
      context.forceChallenge(challengeResponse);
      return;
    }

    String attemptedUsername = MagicLink.getAttemptedUsername(context);
    String sessionConfirmed = context.getAuthenticationSession().getAuthNote(SESSION_CONFIRMED);
    if (StringUtil.isNotBlank(sessionConfirmed)) {
      completeLogin(context);
    } else if (attemptedUsername == null) {
      super.authenticate(context);
    } else {
      String sessionInitiated = context.getAuthenticationSession().getAuthNote(SESSION_INITIATED);
      if (StringUtil.isBlank(sessionInitiated)) {
        log.debugf(
            "Found attempted username %s from previous authenticator, skipping login form",
            attemptedUsername);
        action(context);
      } else {
        challengeWaiting(context, null);
      }
    }
  }

  private boolean sessionExpired(AuthenticationFlowContext context) {
    String expiration = context.getAuthenticationSession().getAuthNote(SESSION_EXPIRATION);
    if (StringUtil.isNotBlank(expiration)) {
      ZonedDateTime expirationTime = ZonedDateTime.parse(expiration);
      boolean expired = expirationTime.isBefore(ZonedDateTime.now());
      if (expired) {
        // Set MLC_STATE to expired when session expires
        context.getAuthenticationSession().setAuthNote(MLC_STATE, STATE_EXPIRED);
      }
      return expired;
    }
    return false;
  }

  /**
   * Clears the magic-link-continuation notes from the authentication session so a stale/expired
   * attempt does not poison it. Without this, {@link #sessionExpired} returns true on every
   * subsequent entry and the user is stuck on the expired page until they open a brand-new tab.
   */
  private void resetContinuationState(AuthenticationFlowContext context) {
    var authSession = context.getAuthenticationSession();
    authSession.removeAuthNote(SESSION_EXPIRATION);
    authSession.removeAuthNote(SESSION_INITIATED);
    authSession.removeAuthNote(SESSION_CONFIRMED);
    authSession.removeAuthNote(MLC_STATE);
    authSession.removeAuthNote(MLC_LAST_POLLED);
    authSession.removeAuthNote(MLC_CODE);
    authSession.removeAuthNote(MLC_CODE_ATTEMPTS);
    authSession.removeAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
  }

  @Override
  public void action(AuthenticationFlowContext context) {
    log.debug("MagicLinkAuthenticator.action");

    // If session is already confirmed, complete the authentication
    String sessionConfirmed = context.getAuthenticationSession().getAuthNote(SESSION_CONFIRMED);
    if (StringUtil.isNotBlank(sessionConfirmed)) {
      log.debugf("[MLC] Session already confirmed in action(), completing authentication");
      completeLogin(context);
      return;
    }

    MultivaluedMap<String, String> formData = context.getHttpRequest().getDecodedFormParameters();
    // Only the waiting page posts a code. Checking SESSION_INITIATED keeps a "code" field from an
    // earlier form in the flow out of here, where it would loop back through authenticate().
    if (formData.containsKey(FIELD_CODE)
        && StringUtil.isNotBlank(
            context.getAuthenticationSession().getAuthNote(SESSION_INITIATED))) {
      verifyCode(context, formData.getFirst(FIELD_CODE));
      return;
    }

    String email = MagicLink.trimToNull(formData.getFirst(AuthenticationManager.FORM_USERNAME));
    // check for empty email
    if (email == null) {
      // - first check for email from previous authenticator
      email = MagicLink.getAttemptedUsername(context);
    }
    log.debugf("email in action is %s", email);
    // - throw error if still empty
    if (email == null) {
      context.getEvent().error(Errors.USER_NOT_FOUND);
      Response challengeResponse =
          challenge(context, getDefaultChallengeMessage(context), FIELD_USERNAME);
      context.failureChallenge(AuthenticationFlowError.INVALID_USER, challengeResponse);
      return;
    }

    String clientId = context.getSession().getContext().getClient().getClientId();

    EventBuilder event = context.newEvent();

    UserModel user =
        MagicLink.getOrCreate(
            context.getSession(),
            context.getRealm(),
            email,
            // create users only for valid email addresses, not for any input in the form
            isForceCreate(context, false) && MagicLink.isValidEmail(email),
            false,
            false,
            MagicLink.registerEvent(event, MAGIC_LINK));

    // check for no/invalid email address
    if (user == null
        || MagicLink.trimToNull(user.getEmail()) == null
        || !MagicLink.isValidEmail(user.getEmail())) {
      context
          .getEvent()
          .detail(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, email)
          .event(EventType.LOGIN_ERROR)
          .error(Errors.INVALID_EMAIL);
      context
          .getAuthenticationSession()
          .setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, email);
      log.debugf("user attempted to login with username/email: %s", email);
      // Unknown users get the same pending session and UI, but no token or email.
      challengePending(context, email);
      return;
    }

    log.debugf("user is %s %s", user.getEmail(), user.isEnabled());

    // check for enabled user
    if (!enabledUser(context, user)) {
      return; // the enabledUser method sets the challenge
    }

    int timeout = getTimeout(context, 10);

    // A throttled send gets exactly the same pending page as a real one, so the cooldown can't be
    // used to tell which addresses have accounts.
    if (EmailDispatch.tryAcquire(
        context.getSession(),
        context.getRealm(),
        user,
        EmailDispatch.cooldownSeconds(context.getAuthenticatorConfig()))) {
      int validityInSecs = 60 * timeout;
      MagicLinkContinuationActionToken token =
          MagicLink.createExpandedActionToken(
              user, clientId, validityInSecs, context.getAuthenticationSession());
      String link = MagicLink.linkFromActionToken(context.getSession(), context.getRealm(), token);
      EmailDispatch.sendAsync(
          context,
          user,
          "magic link continuation",
          (s, u) -> {
            boolean sent = MagicLink.sendMagicLinkContinuationEmail(s, u, link, timeout);
            log.debugf("sent email to %s? %b. Link? %s", u.getEmail(), sent, link);
          });
    } else {
      log.debugf("Skipping magic link continuation email: send cooldown active for user");
    }

    challengePending(context, email);
  }

  private void challengePending(AuthenticationFlowContext context, String email) {
    int timeout = getTimeout(context, 10);
    context
        .getAuthenticationSession()
        .setAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME, email);
    context.getAuthenticationSession().setAuthNote(SESSION_INITIATED, "true");

    String sessionExpiration =
        ZonedDateTime.now()
            .plusMinutes(timeout)
            .plusSeconds(2) // clock skew
            .toString();
    context.getAuthenticationSession().setAuthNote(SESSION_EXPIRATION, sessionExpiration);

    // Set MLC_STATE to pending and auth_session_exp for polling endpoint
    context.getAuthenticationSession().setAuthNote(MLC_STATE, STATE_PENDING);
    long exp = (System.currentTimeMillis() / 1000L) + (timeout * 60);
    context.getAuthenticationSession().setClientNote(AUTH_SESSION_EXP, String.valueOf(exp));
    // Seed the heartbeat so a link click in the first seconds (before the first poll) isn't
    // misread as an abandoned tab; the polling endpoint refreshes it every ~2.5s thereafter.
    context
        .getAuthenticationSession()
        .setAuthNote(MLC_LAST_POLLED, String.valueOf(Time.currentTimeSeconds()));
    // A new request invalidates the code shown for an earlier one.
    context.getAuthenticationSession().removeAuthNote(MLC_CODE);
    context.getAuthenticationSession().removeAuthNote(MLC_CODE_ATTEMPTS);
    MagicLinkContinuationApproval.captureRequest(
        context.getSession(), context.getAuthenticationSession());

    challengeWaiting(context, null);
  }

  /**
   * The code typed on the waiting page must match the one the link showed. Each login allows {@link
   * MagicLinkConstants#MLC_CODE_MAX_ATTEMPTS} wrong codes, then starts over.
   */
  private void verifyCode(AuthenticationFlowContext context, String typed) {
    var authSession = context.getAuthenticationSession();
    if (sessionExpired(context) || !STATE_PENDING.equals(authSession.getAuthNote(MLC_STATE))) {
      authenticate(context); // expired page, or a fresh start
      return;
    }
    String expected = authSession.getAuthNote(MLC_CODE);
    String code = typed == null ? "" : typed.replaceAll("\\s", "");
    if (expected != null
        && MessageDigest.isEqual(
            expected.getBytes(StandardCharsets.UTF_8), code.getBytes(StandardCharsets.UTF_8))) {
      log.debugf("[MLC] Sign-in code accepted for tabId: %s", authSession.getTabId());
      authSession.removeAuthNote(MLC_CODE);
      authSession.removeAuthNote(MLC_CODE_ATTEMPTS);
      authSession.setAuthNote(SESSION_CONFIRMED, "true");
      authSession.setAuthNote(MLC_STATE, STATE_CONFIRMED);
      completeLogin(context);
      return;
    }

    context
        .getEvent()
        .detail(Details.USERNAME, MagicLink.getAttemptedUsername(context))
        .error(Errors.INVALID_CODE);
    int attempts = parseIntOrZero(authSession.getAuthNote(MLC_CODE_ATTEMPTS)) + 1;
    if (attempts >= MLC_CODE_MAX_ATTEMPTS) {
      resetContinuationState(context);
      context.forceChallenge(challenge(context, "magicLinkCodeTooManyAttempts", FIELD_USERNAME));
      return;
    }
    authSession.setAuthNote(MLC_CODE_ATTEMPTS, String.valueOf(attempts));
    challengeWaiting(context, "magicLinkCodeInvalid");
  }

  private void completeLogin(AuthenticationFlowContext context) {
    String attemptedUsername = MagicLink.getAttemptedUsername(context);
    UserModel user;
    if (MagicLink.isValidEmail(attemptedUsername)) {
      user = context.getSession().users().getUserByEmail(context.getRealm(), attemptedUsername);
    } else {
      user = context.getSession().users().getUserByUsername(context.getRealm(), attemptedUsername);
    }
    context.setUser(user);
    context.getAuthenticationSession().setAuthenticatedUser(user);
    context.success();
  }

  /** The waiting page: polls for expiry and takes the code; codeError is a message key or null. */
  private void challengeWaiting(AuthenticationFlowContext context, String codeError) {
    String tabId = context.getAuthenticationSession().getTabId();
    String sessionId = context.getAuthenticationSession().getParentSession().getId();
    String baseUri = context.getUriInfo().getBaseUri().toString();
    if (!baseUri.endsWith("/")) {
      baseUri += "/";
    }
    String pollingUrl =
        baseUri
            + "realms/"
            + context.getRealm().getName()
            + "/magic-link-continuation/"
            + sessionId
            + "/"
            + tabId
            + "/status";
    LoginFormsProvider form =
        context.form().setAttribute("tabId", tabId).setAttribute("pollingUrl", pollingUrl);
    if (codeError != null) {
      form.setAttribute("codeError", codeError);
    }
    context.challenge(form.createForm("view-email-continuation.ftl"));
  }

  private static int parseIntOrZero(String value) {
    try {
      return value == null ? 0 : Integer.parseInt(value);
    } catch (NumberFormatException e) {
      return 0;
    }
  }

  private boolean isForceCreate(AuthenticationFlowContext context, boolean defaultValue) {
    return is(context, CREATE_NONEXISTENT_USER_CONFIG_PROPERTY, defaultValue);
  }

  @Override
  protected boolean validateForm(
      AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
    log.debug("validateForm");
    return validateUser(context, formData);
  }

  @Override
  protected Response challenge(
      AuthenticationFlowContext context, MultivaluedMap<String, String> formData) {
    log.debug("challenge");
    LoginFormsProvider forms = context.form();
    if (!formData.isEmpty()) forms.setFormData(formData);
    return forms.createLoginUsername();
  }

  @Override
  protected Response createLoginForm(LoginFormsProvider form) {
    log.debug("createLoginForm");
    return form.createLoginUsername();
  }

  @Override
  protected String getDefaultChallengeMessage(AuthenticationFlowContext context) {
    log.debug("getDefaultChallengeMessage");
    return context.getRealm().isLoginWithEmailAllowed()
        ? Messages.INVALID_USERNAME_OR_EMAIL
        : Messages.INVALID_USERNAME;
  }

  private int getTimeout(AuthenticationFlowContext context, int defaultValue) {
    AuthenticatorConfigModel authenticatorConfig = context.getAuthenticatorConfig();
    if (authenticatorConfig == null) return defaultValue;

    Map<String, String> config = authenticatorConfig.getConfig();
    if (config == null) return defaultValue;
    try {
      return Integer.parseInt(config.get(TIMEOUT));
    } catch (NumberFormatException e) {
      return defaultValue;
    }
  }
}
