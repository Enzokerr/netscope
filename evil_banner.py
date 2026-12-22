"""Faux service piégé, à lancer en local uniquement."""
import socket

srv = socket.create_server(("127.0.0.1", 9999))
while True:
    conn, _ = srv.accept()
    with conn:
        conn.sendall(b"<script>alert('xss')</script>\r\n")