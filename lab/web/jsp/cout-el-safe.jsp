<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-003 (safe twin) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<div>
  <span class="title"><c:out value="${param.title}" escapeXml="true" /></span>
  <input type="text" name="title" value="<c:out value='${param.title}' escapeXml='true' />" />
</div>
