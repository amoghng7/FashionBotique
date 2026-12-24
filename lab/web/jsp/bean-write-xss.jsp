<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-002 (vulnerable persistent XSS) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ taglib prefix="bean" uri="http://struts.apache.org/tags-bean" %>
<%-- Harmless decoy comment: <bean:write name="commentForm" property="body" filter="false" /> --%>
<div class="customer-comment">
  <bean:write name="commentForm" property="body" filter="false" />
</div>
