<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-020 (vulnerable dynamic JSP include/forward) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<jsp:include page="${param.partial}" />
<jsp:forward page="${param.view}" />
