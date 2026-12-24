<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-001 (safe twin) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<html>
<body>
  <p>Search term: <c:out value="${param.q}" default="" escapeXml="true" /></p>
  <input type="text" name="q" value="<c:out value='${param.q}' default='' escapeXml='true' />" />
</body>
</html>
