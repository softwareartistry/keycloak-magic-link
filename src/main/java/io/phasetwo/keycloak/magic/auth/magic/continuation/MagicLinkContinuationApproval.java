package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_APPROVAL_KEY;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_REQUESTED_AT;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_REQUEST_BROWSER;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_REQUEST_IP;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_REQUEST_LOCATION;
import static io.phasetwo.keycloak.magic.auth.util.MagicLinkConstants.MLC_REQUEST_OS;

import jakarta.ws.rs.core.HttpHeaders;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import org.keycloak.common.util.SecretGenerator;
import org.keycloak.common.util.Time;
import org.keycloak.device.DeviceRepresentationProvider;
import org.keycloak.models.ClientModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.account.DeviceRepresentation;
import org.keycloak.sessions.AuthenticationSessionModel;
import org.keycloak.utils.StringUtil;

/**
 * The approval page opened by the continuation link. Opening the link only shows who asked to sign
 * in; the login is confirmed or declined by a POST from that page. Email link scanners open links
 * but don't submit forms, so they can no longer approve a login.
 */
final class MagicLinkContinuationApproval {

  static final String DECISION_APPROVE = "approve";
  static final String DECISION_DECLINE = "decline";

  private static final DateTimeFormatter UTC_TIME =
      DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm 'UTC'").withZone(ZoneOffset.UTC);

  private MagicLinkContinuationApproval() {}

  /** Records the details of the request asking for the link, for the approval page. */
  static void captureRequest(KeycloakSession session, AuthenticationSessionModel authSession) {
    DeviceRepresentation device =
        session.getProvider(DeviceRepresentationProvider.class).deviceRepresentation();
    setOrRemove(authSession, MLC_REQUEST_IP, session.getContext().getConnection().getRemoteAddr());
    setOrRemove(authSession, MLC_REQUEST_BROWSER, device == null ? null : browser(device));
    setOrRemove(authSession, MLC_REQUEST_OS, device == null ? null : os(device));
    setOrRemove(
        authSession,
        MLC_REQUEST_LOCATION,
        location(session.getContext().getHttpRequest().getHttpHeaders()));
    authSession.setAuthNote(MLC_REQUESTED_AT, Long.toString(Time.currentTimeSeconds()));
  }

  /**
   * The key the approval page must post back. Reused while the page is pending, so opening the link
   * twice (or a scanner opening it first) doesn't invalidate the page the user is looking at.
   */
  static String approvalKey(AuthenticationSessionModel authSession) {
    String key = authSession.getAuthNote(MLC_APPROVAL_KEY);
    if (key == null) {
      key = SecretGenerator.getInstance().randomString();
      authSession.setAuthNote(MLC_APPROVAL_KEY, key);
    }
    return key;
  }

  /** Template attributes for {@code email-approval.ftl}. Missing details are left out. */
  static Map<String, Object> pageAttributes(
      KeycloakSession session, AuthenticationSessionModel authSession, String key) {
    String actionUrl =
        session
            .getContext()
            .getUri()
            .getBaseUriBuilder()
            .path("realms")
            .path(session.getContext().getRealm().getName())
            .path(MagicLinkContinuationStatusProviderFactory.ID)
            .path(authSession.getParentSession().getId())
            .path(authSession.getTabId())
            .path("decision")
            .build()
            .toString();
    ClientModel client = authSession.getClient();
    Map<String, Object> page = new HashMap<>();
    page.put("actionUrl", actionUrl);
    page.put("key", key);
    page.put("app", StringUtil.isBlank(client.getName()) ? client.getClientId() : client.getName());
    putIfPresent(page, "ip", authSession.getAuthNote(MLC_REQUEST_IP));
    putIfPresent(page, "browser", authSession.getAuthNote(MLC_REQUEST_BROWSER));
    putIfPresent(page, "os", authSession.getAuthNote(MLC_REQUEST_OS));
    putIfPresent(page, "location", authSession.getAuthNote(MLC_REQUEST_LOCATION));
    String requestedAt = authSession.getAuthNote(MLC_REQUESTED_AT);
    if (requestedAt != null) {
      try {
        long epoch = Long.parseLong(requestedAt);
        page.put("requestedAt", epoch);
        page.put("requestedAtUtc", UTC_TIME.format(Instant.ofEpochSecond(epoch)));
      } catch (NumberFormatException e) {
        // leave the time out
      }
    }
    return page;
  }

  /**
   * "City, Region, Country" from Cloudflare's visitor location headers, or null when none are
   * present. Only the parts Cloudflare sent are used; an unknown country code ({@code XX}, Tor's
   * {@code T1}) is dropped.
   */
  static String location(HttpHeaders headers) {
    String country = trimToNull(headers.getHeaderString("CF-IPCountry"));
    if (country != null) {
      String name = Locale.of("", country).getDisplayCountry(Locale.ENGLISH);
      country = name.isEmpty() || name.equalsIgnoreCase(country) ? null : name;
    }
    String location =
        Stream.of(
                trimToNull(headers.getHeaderString("CF-IPCity")),
                trimToNull(headers.getHeaderString("CF-Region")),
                country)
            .filter(Objects::nonNull)
            .distinct()
            .collect(Collectors.joining(", "));
    return location.isEmpty() ? null : location;
  }

  /** "Chrome", without the version Keycloak appends ("Chrome/131.0.0"). */
  static String browser(DeviceRepresentation device) {
    String browser = device.getBrowser();
    return browser == null ? null : known(browser.split("/", 2)[0]);
  }

  /** "Windows 10", or just "Windows" when the version is unknown. */
  static String os(DeviceRepresentation device) {
    String os = known(device.getOs());
    String version = known(device.getOsVersion());
    return os == null || version == null ? os : os + " " + version;
  }

  /** Keycloak's user-agent parsing reports what it can't tell as "Unknown" or "Other". */
  private static String known(String value) {
    value = trimToNull(value);
    return value == null
            || DeviceRepresentation.UNKNOWN.equalsIgnoreCase(value)
            || "Other".equalsIgnoreCase(value)
        ? null
        : value;
  }

  private static String trimToNull(String value) {
    return StringUtil.isBlank(value) ? null : value.trim();
  }

  private static void setOrRemove(AuthenticationSessionModel authSession, String note, String v) {
    if (v == null) {
      authSession.removeAuthNote(note);
    } else {
      authSession.setAuthNote(note, v);
    }
  }

  private static void putIfPresent(Map<String, Object> page, String name, String value) {
    if (value != null) {
      page.put(name, value);
    }
  }
}
