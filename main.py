import base64
from fastapi import FastAPI, Request, Response, Header, Form

from starlette.responses import HTMLResponse, PlainTextResponse

from password_manager import PasswordManager

app = FastAPI()
password_manager = PasswordManager("passwords.json")




def get_credentials(request: Request) -> Response | tuple[str, str]:
    if (auth := request.headers.get("authorization")) and auth is not None:
        auth = auth.removeprefix("Basic ")
        auth_decoded = base64.b64decode(auth).decode("utf-8")
        if ":" in auth_decoded:
            username, password = auth_decoded.split(":", 1)
            if username: return username, password


    return Response(
            status_code=401,
            headers={"WWW-Authenticate": "Basic"}
        )

@app.get("/login/", response_class=HTMLResponse)
async def login_form():
    return """
    <h1>Log in</h1>
    <form method="post">
        <p><label>User
            <input name="username" autocomplete="username" required>
        </label></p>
        <p><label>Password
            <input name="password" type="password" autocomplete="current-password">
        </label></p>
        <p><label>TOTP code
            <input name="totp_code" inputmode="numeric"
                   autocomplete="one-time-code" pattern="[0-9]{6}" required>
        </label></p>
        <button type="submit">Log in</button>
    </form>
    """



@app.post("/login/")
async def login(
    username: str = Form(...),
    password: str = Form(""),
    totp_code: str = Form(...),
):
    if (password_manager.check_credentials(username, password, totp_code)):
        return PlainTextResponse("Logged in successfully")

    return PlainTextResponse("Wrong credentials", status_code=401)

@app.get("/register/", response_class=HTMLResponse)
async def register_form():
    return """
    <h1>Register</h1>
    <form method="post">
        <p><label>User
            <input name="username" autocomplete="username" required>
        </label></p>
        <p><label>Password
            <input name="password" type="password" autocomplete="new-password">
        </label></p>
        <button type="submit">Register</button>
    </form>
    """


@app.post("/register/")
async def register(
    username: str = Form(...),
    password: str = Form(""),
):

    totp_secret = password_manager.register(username, password)

    return HTMLResponse(
        f"""
        <h1>Account created</h1>
        <p>Add this key manually to your authenticator as a time-based key:</p>
        <p><code>{totp_secret}</code></p>
        <p><a href="../login/">Log in</a></p>
        """,
        status_code=201,
        headers={"Cache-Control": "no-store"},
    )