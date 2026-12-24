<%-- Non-deployable SAST fixture for CRY-013 (synthetic fake value only). --%>
<%@ page contentType="text/html;charset=UTF-8" %>
<%
    String syntheticApiKey = "SYNTHETIC-FAKE-LAB-API-KEY-DO-NOT-USE-0003";
    request.setAttribute("catalogRegion", "in-west");
    request.setAttribute("labFixtureKey", syntheticApiKey);
%>
<div data-region="${catalogRegion}">fixture-only</div>
