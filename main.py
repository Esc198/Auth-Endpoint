import base64
from fastapi import FastAPI, Request, Response
from starlette.responses import JSONResponse, RedirectResponse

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


@app.get("/login/")
async def login(request: Request):

    if isinstance(credentials := get_credentials(request), Response):
        return credentials

    username, password = credentials

    if password_manager.check_password(username, password):
        return Response(status_code=200, content="Login successful")
    else:
        return Response(
            status_code=401,
            content="Incorrect username or password"
        )

@app.get("/register/")
async def register(request: Request):
    if isinstance(credentials := get_credentials(request), Response):
        return credentials
    username, password = credentials

    password_manager.set_password(username, password)
    return Response(status_code=201, content="Set Successfully")


