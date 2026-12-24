<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-020 (safe twin allowlisted static targets) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<c:choose>
  <c:when test="${param.partial eq 'header'}"><jsp:include page="/WEB-INF/partials/header.jsp" /></c:when>
  <c:when test="${param.partial eq 'footer'}"><jsp:include page="/WEB-INF/partials/footer.jsp" /></c:when>
  <c:otherwise><jsp:include page="/WEB-INF/partials/default.jsp" /></c:otherwise>
</c:choose>
<c:choose>
  <c:when test="${param.view eq 'catalog'}"><jsp:forward page="/WEB-INF/views/catalog.jsp" /></c:when>
  <c:otherwise><jsp:forward page="/WEB-INF/views/home.jsp" /></c:otherwise>
</c:choose>
