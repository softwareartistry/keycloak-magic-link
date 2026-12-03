package io.phasetwo.keycloak.magic.auth.util;

public final class MagicLinkConstants {
  public static final String SESSION_INITIATED = "SESSION_INITIATED";
  public static final String SESSION_EXPIRATION = "SESSION_EXPIRATION";
  public static final String SESSION_CONFIRMED = "SESSION_CONFIRMED";

  public static final String TIMEOUT = "TIMEOUT";

  // Magic Link Continuation state management
  public static final String MLC_STATE = "MLC_STATE";
  public static final String STATE_PENDING = "pending";
  public static final String STATE_CONFIRMED = "confirmed";
  public static final String STATE_EXPIRED = "expired";
  public static final String AUTH_SESSION_EXP = "auth_session_exp";

  // Heartbeat: the polling (original) tab stamps this note on each poll so the link handler can
  // tell whether that tab is still alive before confirming the continuation login.
  public static final String MLC_LAST_POLLED = "MLC_LAST_POLLED";
  // Max age (seconds) of the last poll before the original tab is treated as abandoned. Polling
  // runs every ~2.5s, so 15s tolerates network jitter / retry backoff without false positives.
  public static final int MLC_LIVENESS_THRESHOLD_SECONDS = 15;

  // Sign-in code: shown on the page the link opens, typed on the waiting page to finish the login.
  public static final String MLC_CODE = "MLC_CODE";
  public static final String MLC_CODE_ATTEMPTS = "MLC_CODE_ATTEMPTS";
  // Wrong codes allowed before the login is reset and the user has to start again.
  public static final int MLC_CODE_MAX_ATTEMPTS = 5;
  // Details of the request that asked for the link, shown on the page the link opens.
  public static final String MLC_REQUEST_IP = "MLC_REQUEST_IP";
  public static final String MLC_REQUEST_BROWSER = "MLC_REQUEST_BROWSER";
  public static final String MLC_REQUEST_OS = "MLC_REQUEST_OS";
  public static final String MLC_REQUEST_LOCATION = "MLC_REQUEST_LOCATION";
  public static final String MLC_REQUESTED_AT = "MLC_REQUESTED_AT";
}
