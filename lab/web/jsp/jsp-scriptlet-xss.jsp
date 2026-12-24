<%-- NON-DEPLOYABLE LAB FIXTURE: WEB-001 (vulnerable) --%>
<%@ page contentType="text/html; charset=UTF-8" %>
<%
    String query = request.getParameter("q");
    if (query == null) { query = ""; }
    // Harmless decoy comment: <%= query %>
%>
<html>
<body>
  <p>Search term: <%= query %></p>
  <input type="text" name="q" value="<%= query %>" />
</body>
</html>
