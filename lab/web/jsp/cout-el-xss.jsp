<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-003 (vulnerable c:out escapeXml=false and direct EL) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<div>
  <span class="title"><c:out value="${param.title}" escapeXml="false" /></span>
  <input type="text" name="title" value="${param.title}" />
</div>
