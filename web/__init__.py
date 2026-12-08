"""FileCrypt as a web application: a FastAPI server, a browser interface, and an API.

    from filecrypt.web.app import create_app

`filecrypt-web` (cli.py) is the supported way to run it, because it refuses to listen
beyond this computer without TLS. Nothing is imported here so that `filecrypt.client`
can use channel.py without pulling in the server.
"""
