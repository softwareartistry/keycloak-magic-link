package io.phasetwo.keycloak.magic;

import static org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME;
import static org.keycloak.models.utils.KeycloakModelUtils.findUserByNameOrEmail;

import com.google.common.base.Strings;
import com.google.common.collect.ImmutableList;
import com.google.common.collect.Maps;
import io.phasetwo.keycloak.magic.auth.magic.MagicLinkActionToken;
import io.phasetwo.keycloak.magic.auth.magic.MagicLinkAuthenticatorFactory;
import io.phasetwo.keycloak.magic.auth.magic.continuation.MagicLinkContinuationActionToken;
import jakarta.ws.rs.core.UriBuilder;
import jakarta.ws.rs.core.UriInfo;
import java.lang.reflect.Method;
import java.net.URI;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.OptionalInt;
import java.util.Properties;
import java.util.function.Consumer;
import java.util.stream.Collectors;
import lombok.extern.jbosslog.JBossLog;
import org.keycloak.Config;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.actiontoken.DefaultActionToken;
import org.keycloak.common.util.Time;
import org.keycloak.email.EmailException;
import org.keycloak.email.EmailTemplateProvider;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.forms.login.LoginFormsProvider;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticationFlowModel;
import org.keycloak.models.ClientModel;
import org.keycloak.models.Constants;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.models.KeycloakSessionTask;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.KeycloakModelUtils;
import org.keycloak.protocol.oidc.OIDCLoginProtocol;
import org.keycloak.protocol.oidc.utils.RedirectUtils;
import org.keycloak.provider.ProviderFactory;
import org.keycloak.services.Urls;
import org.keycloak.services.resources.LoginActionsService;
import org.keycloak.services.resources.RealmsResource;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.theme.Theme;
import org.keycloak.utils.EmailValidationUtil;

/** common utilities for Magic Link authentication, used by the authenticator and resource */
@JBossLog
public final class MagicLink {

  private MagicLink() {}

  public static String MAGIC_LINK = "magic";
  public static String EMAIL_OTP = "email-otp";

  /** Default validity for a magic link action token when none is configured: 10 minutes. */
  public static final int DEFAULT_MAGIC_LINK_VALIDITY_SECONDS = 60 * 10;

  public static final String CREATE_NONEXISTENT_USER_CONFIG_PROPERTY =
      "ext-magic-create-nonexistent-user";
  public static final String EMAIL_OTP_SUBJECT_WITH_CODE_CONFIG_PROPERTY =
      "ext-magic-email-otp-subject-with-code";

  public static Consumer<UserModel> registerEvent(
      final EventBuilder event, String authenticatorName) {
    return new Consumer<UserModel>() {
      @Override
      public void accept(UserModel user) {
        event
            .event(EventType.REGISTER)
            .detail(Details.REGISTER_METHOD, authenticatorName)
            .detail(Details.USERNAME, user.getUsername())
            .detail(Details.EMAIL, user.getEmail())
            .user(user)
            .success();
      }
    };
  }

  public static UserModel getOrCreate(
      KeycloakSession session,
      RealmModel realm,
      String email,
      boolean forceCreate,
      boolean updateProfile,
      boolean updatePassword) {
    return getOrCreate(session, realm, email, forceCreate, updateProfile, updatePassword, null);
  }

  public static UserModel findUser(
      KeycloakSession session, RealmModel realm, String emailOrUsername) {
    // username or email is required, if not provided or empty, exit early and return null
    if (trimToNull(emailOrUsername) == null) {
      return null;
    }

    return findUserByNameOrEmail(session, realm, emailOrUsername);
  }

  public static UserModel getOrCreate(
      KeycloakSession session,
      RealmModel realm,
      String emailOrUsername,
      boolean forceCreate,
      boolean updateProfile,
      boolean updatePassword,
      Consumer<UserModel> onNew) {

    UserModel user = findUser(session, realm, emailOrUsername);
    // If the user does not exist, we create it ONLY if forceCreate is true, and never from a blank
    // email/username (findUser returns null for those as well)
    if (user == null && forceCreate && trimToNull(emailOrUsername) != null) {
      user = session.users().addUser(realm, emailOrUsername);
      user.setEnabled(true);

      if (MagicLink.isValidEmail(emailOrUsername)) {
        user.setEmail(emailOrUsername);
      }

      if (onNew != null) {
        onNew.accept(user);
      }
      if (updatePassword) {
        user.addRequiredAction(UserModel.RequiredAction.UPDATE_PASSWORD);
      }
      if (updateProfile) {
        user.addRequiredAction(UserModel.RequiredAction.UPDATE_PROFILE);
      }
    }

    return user;
  }

  public static MagicLinkContinuationActionToken createExpandedActionToken(
      UserModel user, String clientId, int validityInSecs, AuthenticationSessionModel authSession) {
    log.debugf(
        "Attempting MagicLinkContinuationAuthenticator for %s, %s, %s, %s",
        user.getEmail(), clientId, authSession.getParentSession().getId(), authSession.getTabId());

    String nonce = authSession.getClientNote(OIDCLoginProtocol.NONCE_PARAM);
    int absoluteExpirationInSecs = (int) (Time.currentTimeSeconds() + validityInSecs);
    MagicLinkContinuationActionToken token =
        new MagicLinkContinuationActionToken(
            user.getId(),
            absoluteExpirationInSecs,
            clientId,
            nonce,
            authSession.getParentSession().getId(),
            authSession.getTabId(),
            authSession.getRedirectUri());
    return token;
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user,
      String clientId,
      OptionalInt validity,
      Boolean rememberMe,
      AuthenticationSessionModel authSession,
      Boolean isActionTokenPersistent) {
    String redirectUri = authSession.getRedirectUri();
    String scope = authSession.getClientNote(OIDCLoginProtocol.SCOPE_PARAM);
    String state = authSession.getClientNote(OIDCLoginProtocol.STATE_PARAM);
    String nonce = authSession.getClientNote(OIDCLoginProtocol.NONCE_PARAM);
    String codeChallenge = authSession.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_PARAM);
    String codeChallengeMethod =
        authSession.getClientNote(OIDCLoginProtocol.CODE_CHALLENGE_METHOD_PARAM);
    String responseMode = authSession.getClientNote(OIDCLoginProtocol.RESPONSE_MODE_PARAM);
    log.debugf(
        "Attempting MagicLinkAuthenticator for %s, %s, %s", user.getEmail(), clientId, redirectUri);
    log.debugf(
        "MagicLinkAuthenticator extra vars %s %s %s %b %s",
        scope, state, nonce, rememberMe, responseMode);
    return createActionToken(
        user,
        clientId,
        redirectUri,
        validity,
        scope,
        nonce,
        state,
        codeChallenge,
        codeChallengeMethod,
        rememberMe,
        isActionTokenPersistent,
        responseMode);
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user,
      String clientId,
      String redirectUri,
      OptionalInt validity,
      String scope,
      String nonce,
      String state,
      String codeChallenge,
      String codeChallengeMethod,
      Boolean rememberMe) {
    return createActionToken(
        user,
        clientId,
        redirectUri,
        validity,
        scope,
        nonce,
        state,
        codeChallenge,
        codeChallengeMethod,
        rememberMe,
        true,
        null);
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user,
      String clientId,
      String redirectUri,
      OptionalInt validity,
      String scope,
      String nonce,
      String state,
      String codeChallenge,
      String codeChallengeMethod,
      Boolean rememberMe,
      Boolean isActionTokenPersistent,
      String responseMode) {
    // build the action token
    int validityInSecs = validity.orElse(DEFAULT_MAGIC_LINK_VALIDITY_SECONDS);
    int absoluteExpirationInSecs = (int) (Time.currentTimeSeconds() + validityInSecs);
    MagicLinkActionToken token =
        new MagicLinkActionToken(
            user.getId(),
            absoluteExpirationInSecs,
            clientId,
            redirectUri,
            scope,
            nonce,
            state,
            codeChallenge,
            codeChallengeMethod,
            rememberMe,
            isActionTokenPersistent,
            responseMode);
    return token;
  }

  public static MagicLinkActionToken createActionToken(
      UserModel user, String clientId, String redirectUri, OptionalInt validity) {
    return createActionToken(
        user, clientId, redirectUri, validity, null, null, null, null, null, false, true, null);
  }

  public static String linkFromActionToken(
      KeycloakSession session, RealmModel realm, DefaultActionToken token) {
    UriInfo uriInfo = session.getContext().getUri();

    // This is a workaround for situations where the realm you are using to call this (e.g. master)
    // is different than the one you are generating the action token for. Because the
    // SignatureProvider
    // assumes the value that is set in session.getContext().getRealm() has the keys it should use,
    // we
    // need to temporarily reset it
    RealmModel r = session.getContext().getRealm();
    log.debugf("realm %s session.context.realm %s", realm.getName(), r.getName());
    // Because of the risk, throw an exception for master realm
    if (Config.getAdminRealm().equals(realm.getName())) {
      throw new IllegalStateException(
          String.format("Magic links not allowed for %s realm", Config.getAdminRealm()));
    }
    session.getContext().setRealm(realm);

    UriBuilder builder =
        actionTokenBuilder(
            uriInfo.getBaseUri(), token.serialize(session, realm, uriInfo), token.getIssuedFor());

    // and then set it back
    session.getContext().setRealm(r);
    return builder.build(realm.getName()).toString();
  }

  public static boolean validateRedirectUri(
      KeycloakSession session, String redirectUri, ClientModel client) {
    String redirect = RedirectUtils.verifyRedirectUri(session, redirectUri, client);
    log.debugf("Redirect after verify %s -> %s", redirectUri, redirect);
    return (redirectUri.equals(redirect));
  }

  private static UriBuilder actionTokenBuilder(URI baseUri, String tokenString, String clientId) {
    log.debugf("baseUri: %s, tokenString: %s, clientId: %s", baseUri, tokenString, clientId);
    return Urls.realmBase(baseUri)
        .path(RealmsResource.class, "getLoginActionsService")
        .path(LoginActionsService.class, "executeActionToken")
        .queryParam(Constants.KEY, tokenString)
        .queryParam(Constants.CLIENT_ID, clientId);
  }

  public static boolean sendMagicLinkEmail(KeycloakSession session, UserModel user, String link) {
    return sendMagicLinkEmail(session, user, link, -1);
  }

  public static boolean sendMagicLinkEmail(
      KeycloakSession session, UserModel user, String link, int expirationInMinutes) {
    RealmModel realm = session.getContext().getRealm();
    ClientModel client = session.getContext().getClient();
    try {
      EmailTemplateProvider emailTemplateProvider =
          session.getProvider(EmailTemplateProvider.class);
      String realmName = getRealmName(realm);
      String clientName = getClientName(client);
      String clientId = client.getClientId();
      List<Object> subjAttr = ImmutableList.of(realmName, clientName);
      Map<String, Object> bodyAttr = Maps.newHashMap();
      bodyAttr.put("realmName", realmName);
      bodyAttr.put("clientName", clientName);
      bodyAttr.put("clientId", clientId);
      bodyAttr.put("magicLink", link);
      emailTemplateProvider
          .setRealm(realm)
          .setUser(user)
          .setAttribute("realmName", realmName)
          .setAttribute("clientName", clientName)
          .setAttribute("clientId", clientId);
      addLinkExpirationAttributes(
          session, user, expirationInMinutes, bodyAttr, emailTemplateProvider);
      emailTemplateProvider.send("magicLinkSubject", subjAttr, "magic-link-email.ftl", bodyAttr);
      return true;
    } catch (EmailException e) {
      log.error("Failed to send magic link email", e);
    }
    return false;
  }

  public static boolean sendMagicLinkContinuationEmail(
      KeycloakSession session, UserModel user, String link) {
    return sendMagicLinkContinuationEmail(session, user, link, -1);
  }

  public static boolean sendMagicLinkContinuationEmail(
      KeycloakSession session, UserModel user, String link, int expirationInMinutes) {
    RealmModel realm = session.getContext().getRealm();
    ClientModel client = session.getContext().getClient();
    try {
      EmailTemplateProvider emailTemplateProvider =
          session.getProvider(EmailTemplateProvider.class);
      String realmName = getRealmName(realm);
      String clientName = getClientName(client);
      String clientId = client.getClientId();
      List<Object> subjAttr = ImmutableList.of(realmName, clientName);
      Map<String, Object> bodyAttr = Maps.newHashMap();
      bodyAttr.put("realmName", realmName);
      bodyAttr.put("clientName", clientName);
      bodyAttr.put("clientId", clientId);
      bodyAttr.put("magicLink", link);
      emailTemplateProvider
          .setRealm(realm)
          .setUser(user)
          .setAttribute("realmName", realmName)
          .setAttribute("clientName", clientName)
          .setAttribute("clientId", clientId);
      addLinkExpirationAttributes(
          session, user, expirationInMinutes, bodyAttr, emailTemplateProvider);
      emailTemplateProvider.send(
          "magicLinkContinuationSubject", subjAttr, "magic-link-continuation-email.ftl", bodyAttr);
      return true;
    } catch (EmailException e) {
      log.error("Failed to send magic link continuation email", e);
    }
    return false;
  }

  /**
   * Adds the link-expiry values to the email model when a positive expiration is known. Exposes two
   * attributes to the template: {@code linkExpiration} (raw minutes) and {@code linkExpirationText}
   * (a localized human string like "10 minutes" / "1 day"). A non-positive value means "unknown",
   * in which case nothing is added and existing behavior is preserved.
   */
  private static void addLinkExpirationAttributes(
      KeycloakSession session,
      UserModel user,
      int expirationInMinutes,
      Map<String, Object> bodyAttr,
      EmailTemplateProvider emailTemplateProvider) {
    if (expirationInMinutes <= 0) {
      return;
    }
    String linkExpirationText = formatLinkExpiration(session, user, expirationInMinutes);
    bodyAttr.put("linkExpiration", expirationInMinutes);
    bodyAttr.put("linkExpirationText", linkExpirationText);
    emailTemplateProvider
        .setAttribute("linkExpiration", expirationInMinutes)
        .setAttribute("linkExpirationText", linkExpirationText);
  }

  /**
   * Sets the link-expiry values on a login page form, mirroring what {@link
   * #addLinkExpirationAttributes} does for emails so page, email and token all agree. Exposes {@code
   * linkExpiration} (raw minutes) and {@code linkExpirationText} (a localized human string like "10
   * minutes" / "1 day"). A non-positive value adds nothing, so the template simply falls back to its
   * own {@code !"..."} default and never throws. Returns the same form for fluent chaining.
   */
  public static LoginFormsProvider addLinkExpirationFormAttributes(
      LoginFormsProvider form, KeycloakSession session, UserModel user, int expirationInMinutes) {
    if (expirationInMinutes <= 0) {
      return form;
    }
    return form.setAttribute("linkExpiration", expirationInMinutes)
        .setAttribute(
            "linkExpirationText", formatLinkExpiration(session, user, expirationInMinutes));
  }

  /**
   * Formats an expiration (minutes) into a localized human string such as "10 minutes" / "1 day".
   * Reuses Keycloak's own {@code LinkExpirationFormatterMethod} against the realm's email-theme
   * messages, reached reflectively so we don't need a compile-time FreeMarker dependency (the class
   * implements a FreeMarker interface). Falls back to a plain string if anything fails, so a
   * formatting problem can never block the email from being sent.
   */
  public static String formatLinkExpiration(
      KeycloakSession session, UserModel user, int expirationInMinutes) {
    try {
      Locale locale = session.getContext().resolveLocale(user);
      Theme theme = session.theme().getTheme(Theme.Type.EMAIL);
      Properties messages = theme.getMessages(locale);
      Class<?> formatterClass =
          Class.forName("org.keycloak.theme.beans.LinkExpirationFormatterMethod");
      Object formatter =
          formatterClass
              .getConstructor(Properties.class, Locale.class)
              .newInstance(messages, locale);
      // format() works in SECONDS (the public exec() multiplies its minutes argument by 60 before
      // calling it), so convert minutes -> seconds here.
      Method format = formatterClass.getDeclaredMethod("format", long.class);
      format.setAccessible(true);
      return String.valueOf(format.invoke(formatter, expirationInMinutes * 60L));
    } catch (Exception e) {
      log.warn("Failed to format link expiration; using fallback", e);
      return expirationInMinutes + " minutes";
    }
  }

  public static boolean sendOtpEmail(
      KeycloakSession session, UserModel user, String code, Boolean subjectWithCode) {
    RealmModel realm = session.getContext().getRealm();
    ClientModel client = session.getContext().getClient();
    try {
      EmailTemplateProvider emailTemplateProvider =
          session.getProvider(EmailTemplateProvider.class);
      String realmName = getRealmName(realm);
      String clientName = getClientName(client);
      List<Object> subjAttr = ImmutableList.of(realmName, clientName, code);
      Map<String, Object> bodyAttr = Maps.newHashMap();
      bodyAttr.put("code", code);
      String subjectFormatKey = subjectWithCode ? "otpSubjectWithCode" : "otpSubject";
      emailTemplateProvider
          .setRealm(realm)
          .setUser(user)
          .setAttribute("realmName", realmName)
          .setAttribute("clientName", clientName)
          .send(subjectFormatKey, subjAttr, "otp-email.ftl", bodyAttr);
      return true;
    } catch (EmailException e) {
      log.error("Failed to send otp mail", e);
    }
    return false;
  }

  public static String getRealmName(RealmModel realm) {
    return Strings.isNullOrEmpty(realm.getDisplayName()) ? realm.getName() : realm.getDisplayName();
  }

  public static String getClientName(ClientModel client) {
    return Strings.isNullOrEmpty(client.getName()) ? client.getClientId() : client.getName();
  }

  public static final String MAGIC_LINK_AUTH_FLOW_ALIAS = "magic link";
  public static final String COOKIE_PROVIDER_ID =
      org.keycloak.authentication.authenticators.browser.CookieAuthenticatorFactory.PROVIDER_ID;
  public static final String IDP_REDIRECTOR_PROVIDER_ID =
      org.keycloak.authentication.authenticators.browser.IdentityProviderAuthenticatorFactory
          .PROVIDER_ID;
  public static final String MAGIC_LINK_PROVIDER_ID = MagicLinkAuthenticatorFactory.PROVIDER_ID;

  public static void realmPostCreate(
      KeycloakSessionFactory factory, RealmModel.RealmPostCreateEvent event) {
    setupDefaultFlow(event.getKeycloakSession(), event.getCreatedRealm());
  }

  public static void realmPostCreateInTransaction(
      KeycloakSessionFactory factory, RealmModel.RealmPostCreateEvent event) {
    final String name = event.getCreatedRealm().getName();
    KeycloakModelUtils.runJobInTransaction(
        factory,
        new KeycloakSessionTask() {
          @Override
          public void run(KeycloakSession session) {
            try {
              setupDefaultFlow(session, session.realms().getRealmByName(name));
            } catch (Exception e) {
              log.warn("Error setting up default magic link flow", e);
            }
          }
        });
  }

  public static void setupDefaultFlow(KeycloakSession session, RealmModel realm) {
    AuthenticationFlowModel flow = realm.getFlowByAlias(MAGIC_LINK_AUTH_FLOW_ALIAS);
    if (flow != null) {
      log.infof("%s flow exists. Skipping.", MAGIC_LINK_AUTH_FLOW_ALIAS);
      return;
    }

    log.infof("creating built-in auth flow for %s", MAGIC_LINK_AUTH_FLOW_ALIAS);
    flow = new AuthenticationFlowModel();
    flow.setAlias(MAGIC_LINK_AUTH_FLOW_ALIAS);
    flow.setBuiltIn(true);
    flow.setProviderId("basic-flow");
    flow.setDescription("Simple magic link authentication flow.");
    flow.setTopLevel(true);
    flow = realm.addAuthenticationFlow(flow);

    // cookie
    addExecutionToFlow(
        session,
        realm,
        flow,
        COOKIE_PROVIDER_ID,
        AuthenticationExecutionModel.Requirement.ALTERNATIVE);
    // kerberos?
    // identity provider redirector
    addExecutionToFlow(
        session,
        realm,
        flow,
        IDP_REDIRECTOR_PROVIDER_ID,
        AuthenticationExecutionModel.Requirement.ALTERNATIVE);

    // forms
    AuthenticationFlowModel forms = new AuthenticationFlowModel();
    forms.setAlias(String.format("%s %s", MAGIC_LINK_AUTH_FLOW_ALIAS, "forms"));
    forms.setProviderId("basic-flow");
    forms.setDescription("Forms for simple magic link authentication flow.");
    forms.setTopLevel(false);
    forms = realm.addAuthenticationFlow(forms);

    AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
    execution.setParentFlow(flow.getId());
    execution.setFlowId(forms.getId());
    execution.setRequirement(AuthenticationExecutionModel.Requirement.ALTERNATIVE);
    execution.setAuthenticatorFlow(true);
    execution.setPriority(getNextPriority(realm, flow));
    execution = realm.addAuthenticatorExecution(execution);

    addExecutionToFlow(
        session,
        realm,
        forms,
        MAGIC_LINK_PROVIDER_ID,
        AuthenticationExecutionModel.Requirement.REQUIRED);
  }

  private static int getNextPriority(RealmModel realm, AuthenticationFlowModel parentFlow) {
    List<AuthenticationExecutionModel> executions =
        realm.getAuthenticationExecutionsStream(parentFlow.getId()).collect(Collectors.toList());
    return executions.isEmpty() ? 0 : executions.get(executions.size() - 1).getPriority() + 1;
  }

  private static void addExecutionToFlow(
      KeycloakSession session,
      RealmModel realm,
      AuthenticationFlowModel flow,
      String providerId,
      AuthenticationExecutionModel.Requirement requirement) {
    boolean hasExecution =
        realm
                .getAuthenticationExecutionsStream(flow.getId())
                .filter(e -> providerId.equals(e.getAuthenticator()))
                .count()
            > 0;

    if (!hasExecution) {
      log.infof("adding execution %s for auth flow for %s", providerId, flow.getAlias());
      ProviderFactory f =
          session.getKeycloakSessionFactory().getProviderFactory(Authenticator.class, providerId);
      AuthenticationExecutionModel execution = new AuthenticationExecutionModel();
      execution.setParentFlow(flow.getId());
      execution.setRequirement(requirement);
      execution.setAuthenticatorFlow(false);
      execution.setAuthenticator(providerId);
      execution = realm.addAuthenticatorExecution(execution);
    }
  }

  public static boolean isValidEmail(String email) {
    // Keycloak's own check, the one its mail sender applies to recipients. InternetAddress also
    // accepted display-name and comment forms such as "Eve <alice@example.com>".
    return email != null && EmailValidationUtil.isValidEmail(email);
  }

  public static String getAttemptedUsername(AuthenticationFlowContext context) {
    if (context.getUser() != null && context.getUser().getEmail() != null) {
      return context.getUser().getEmail();
    }
    String username =
        trimToNull(context.getAuthenticationSession().getAuthNote(ATTEMPTED_USERNAME));
    if (username != null) {
      if (MagicLink.isValidEmail(username)) {
        return username;
      }
      UserModel user = context.getSession().users().getUserByUsername(context.getRealm(), username);
      if (user != null && user.getEmail() != null) {
        return user.getEmail();
      }
    }
    return null;
  }

  public static String trimToNull(final String s) {
    if (s == null) {
      return null;
    }
    String trimmed = s.trim();
    if ("".equalsIgnoreCase(trimmed)) trimmed = null;
    return trimmed;
  }
}
