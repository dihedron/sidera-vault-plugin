load("@op//http", "http")
REQUIRES = requires(sidera = "[0.13.0,)")

def main(ctx):
    send = lambda ref: http.request(url = "URL", secret_body = secret(ref)).out.body
    return [send("vault:secret/db#password"), send("vault:database/creds/app#username"), send("vault:database/creds/app#password"), send("vault:database/creds/app#password")]
