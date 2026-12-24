<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-004 (vulnerable EL in JS, event handler, CSS, href) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<html>
<body>
  <a id="promoLink" href="${param.next}" style="color: ${param.color}" onclick="track('${param.label}')">Promo</a>
  <script>
    var currentUser = "${param.user}";
  </script>
</body>
</html>
