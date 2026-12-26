<%
' Every cookie value as classic ASP reads it, one "cookie=value" a line; the values of "a=1&b=2" under the cookie's name (block 40).
Dim n, k
Response.ContentType = "text/plain"
For Each n In Request.Cookies
    If Request.Cookies(n).HasKeys Then
        For Each k In Request.Cookies(n)
            Response.Write n & "=" & Request.Cookies(n)(k) & vbLf
        Next
    Else
        Response.Write n & "=" & Request.Cookies(n) & vbLf
    End If
Next
' Every form field the same way (rows 40k and 40l).
For Each n In Request.Form
    Response.Write n & "=" & Request.Form(n) & vbLf
Next
%>
