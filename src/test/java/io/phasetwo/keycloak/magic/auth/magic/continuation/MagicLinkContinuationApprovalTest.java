package io.phasetwo.keycloak.magic.auth.magic.continuation;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import jakarta.ws.rs.core.HttpHeaders;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.keycloak.representations.account.DeviceRepresentation;

class MagicLinkContinuationApprovalTest {

  // country, city, region -> expected location (empty = no location line)
  @ParameterizedTest
  @CsvSource(
      nullValues = "null",
      value = {
        "IN,     Mumbai, Maharashtra, 'Mumbai, Maharashtra, India'",
        "IN,     null,   null,        India",
        "null,   Mumbai, null,        Mumbai",
        "us,     null,   null,        United States",
        "XX,     null,   null,        null",
        "T1,     null,   null,        null",
        "null,   null,   null,        null",
        "'',     ' ',    null,        null",
        "SG,     Singapore, Singapore, Singapore"
      })
  void location_usesOnlyTheCloudflareHeadersPresent(
      String country, String city, String region, String expected) {
    HttpHeaders headers = mock(HttpHeaders.class);
    when(headers.getHeaderString("CF-IPCountry")).thenReturn(country);
    when(headers.getHeaderString("CF-IPCity")).thenReturn(city);
    when(headers.getHeaderString("CF-Region")).thenReturn(region);
    assertEquals(expected, MagicLinkContinuationApproval.location(headers));
  }

  // browser, os, osVersion -> expected browser, expected os
  @ParameterizedTest
  @CsvSource(
      nullValues = "null",
      value = {
        "Chrome/131.0.0, Windows,  10,      Chrome,  Windows 10",
        "Firefox/133.0,  Linux,    Unknown, Firefox, Linux",
        "Other/Unknown,  Other,    Unknown, null,    null",
        "Other,          Unknown,  null,    null,    null",
        "null,           Mac OS X, null,    null,    Mac OS X"
      })
  void device_dropsVersionsAndUnknowns(
      String browser, String os, String osVersion, String expectedBrowser, String expectedOs) {
    DeviceRepresentation device = new DeviceRepresentation();
    device.setBrowser(browser);
    device.setOs(os);
    device.setOsVersion(osVersion);
    assertEquals(expectedBrowser, MagicLinkContinuationApproval.browser(device));
    assertEquals(expectedOs, MagicLinkContinuationApproval.os(device));
  }
}
