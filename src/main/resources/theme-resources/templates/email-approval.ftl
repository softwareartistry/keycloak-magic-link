<#-- Opened from the continuation email. Opening the link changes nothing; the login is approved or
     declined only by posting this form. Rendered again with approval.declined after a Decline. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayRequiredFields=false displayMessage=false; section>
  <#if section = "header">
    <#if approval.declined??>${msg("magicLinkApprovalDeclinedTitle")}<#else>${msg("magicLinkApprovalTitle")}</#if>
  <#elseif section = "form">
    <#if approval.declined??>
      <p id="mla-declined">${msg("magicLinkApprovalDeclined")}</p>
    <#else>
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
      <form id="mla-form" method="post" action="${approval.actionUrl}">
        <input type="hidden" name="key" value="${approval.key}">
        <div class="${properties.kcFormButtonsClass!}">
          <button type="submit" name="decision" value="approve" id="mla-approve"
                  class="${properties.kcButtonClass!} ${properties.kcButtonPrimaryClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}">${msg("magicLinkApprovalApprove")}</button>
          <button type="submit" name="decision" value="decline" id="mla-decline"
                  class="${properties.kcButtonClass!} ${properties.kcButtonDefaultClass!} ${properties.kcButtonBlockClass!} ${properties.kcButtonLargeClass!}">${msg("magicLinkApprovalDecline")}</button>
        </div>
      </form>
      <p id="mla-not-you">${msg("magicLinkApprovalNotYou")}</p>
      <script>
        // Show the request time in the viewer's own time zone; the UTC text stays without JS.
        (function () {
          var el = document.getElementById("mla-time");
          if (el) el.textContent = new Date(Number(el.dataset.epoch) * 1000).toLocaleString();
        })();
      </script>
    </#if>
  </#if>
</@layout.registrationLayout>
