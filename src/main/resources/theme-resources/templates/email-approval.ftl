<#-- Opened from the continuation email. Opening the link changes nothing; it shows who asked to sign
     in and the code to type on the waiting page, which is what finishes the login. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayRequiredFields=false displayMessage=false; section>
  <#if section = "header">
    ${msg("magicLinkApprovalTitle")}
  <#elseif section = "form">
    <p id="mla-intro">${msg("magicLinkApprovalIntro")}</p>
    <dl id="mla-details">
      <dt>${msg("magicLinkApprovalApp")}</dt>
      <dd id="mla-app">${advancedMsg(approval.app)}</dd>
      <#if approval.browser??>
        <dt>${msg("magicLinkApprovalBrowser")}</dt>
        <dd id="mla-browser">${approval.browser}</dd>
      </#if>
      <#if approval.os??>
        <dt>${msg("magicLinkApprovalOs")}</dt>
        <dd id="mla-os">${approval.os}</dd>
      </#if>
      <#if approval.location??>
        <dt>${msg("magicLinkApprovalLocation")}</dt>
        <dd id="mla-location">${approval.location}</dd>
      </#if>
      <#if approval.ip??>
        <dt>${msg("magicLinkApprovalIp")}</dt>
        <dd id="mla-ip">${approval.ip}</dd>
      </#if>
      <#if approval.requestedAt??>
        <dt>${msg("magicLinkApprovalTime")}</dt>
        <dd><time id="mla-time" data-epoch="${approval.requestedAt?c}">${approval.requestedAtUtc}</time></dd>
      </#if>
    </dl>
    <p id="mla-code-label">${msg("magicLinkApprovalCodeLabel")}</p>
    <p id="mla-code" style="font-size:2em;font-weight:bold;letter-spacing:0.3em;text-align:center">${approval.code}</p>
    <p id="mla-not-you">${msg("magicLinkApprovalNotYou")}</p>
    <script>
      // Show the request time in the viewer's own time zone; the UTC text stays without JS.
      (function () {
        var el = document.getElementById("mla-time");
        if (el) el.textContent = new Date(Number(el.dataset.epoch) * 1000).toLocaleString();
      })();
    </script>
  </#if>
</@layout.registrationLayout>
