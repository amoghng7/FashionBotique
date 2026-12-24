<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-002 (safe twin) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%@ taglib prefix="bean" uri="http://struts.apache.org/tags-bean" %>
<div class="customer-comment">
  <bean:write name="commentForm" property="body" filter="true" />
</div>
