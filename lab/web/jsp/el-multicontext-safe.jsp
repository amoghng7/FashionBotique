<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-004 (safe twin using data attributes, fixed handlers, allowlisted CSS/URL) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<c:set var="safeHref" value="/catalog" />
<c:if test="${param.next eq 'sale'}"><c:set var="safeHref" value="/catalog/sale" /></c:if>
<c:set var="safeClass" value="theme-default" />
<c:if test="${param.color eq 'accent'}"><c:set var="safeClass" value="theme-accent" /></c:if>
<html>
<body>
  <a id="promoLink"
     href="${safeHref}"
     class="${safeClass}"
     data-label="<c:out value='${param.label}' escapeXml='true' />"
     data-user="<c:out value='${param.user}' escapeXml='true' />">Promo</a>
  <script>
    (function () {
      var link = document.getElementById("promoLink");
      link.addEventListener("click", function () {
        var label = link.dataset.label || "";
        document.body.setAttribute("data-last-label", label);
      });
    })();
  </script>
</body>
</html>
