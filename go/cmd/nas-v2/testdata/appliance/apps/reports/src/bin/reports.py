from http.server import HTTPServer, SimpleHTTPRequestHandler

HTTPServer(("0.0.0.0", 8070), SimpleHTTPRequestHandler).serve_forever()
