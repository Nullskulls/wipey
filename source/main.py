import os
import db
from slack_bolt import App
# from slack_bolt.oauth.oauth_settings import OAuthSettings
from slack_bolt.adapter.socket_mode import SocketModeHandler
from slack_sdk import WebClient
from dotenv import load_dotenv
from views import RenderTemplate
from auth import Encrypter
from handlers import MessageHandler

load_dotenv()

SLACK_APP_TOKEN = os.environ.get("SLACK_APP_TOKEN")
SLACK_BOT_TOKEN = os.environ.get("SLACK_BOT_TOKEN")
SLACK_SIGNING_SECRET = os.environ.get("SLACK_SIGNING_SECRET")

app = App(
    token=SLACK_BOT_TOKEN,
    signing_secret=SLACK_SIGNING_SECRET,
)

render_template = RenderTemplate(app.client)

encrypter = Encrypter()

handler = MessageHandler()

@app.command("/wipey")
def wipe_command(ack, body, respond):
    ack()

    user_id = body["user_id"]
    passkey = body["text"].strip()

    row = db.methods.get_user(user_id)
    if not row:
        respond("User does not exist")
        return

    try:
        token = encrypter.decrypt_token(passkey=passkey, encrypted_token=row.encrypted_token)
    except Exception:
        respond("wrong passkey")
        return
    print(token[:5])

    user_client = WebClient(token=token)

    ok = handler.purge_message(user_client, channel="D09916ZAFD1", message_ts="1796482618.573479", thread_ts=None)
    print("deleted" if ok else "failed")

@app.event("app_home_opened")
def home_tab(event):
    render_template.render_home_tab(user_id=event["user"])

@app.action("submit_token")
def handle_submit(ack, body):
    ack()

    user_id = body["user"]["id"]

    token = (
        body["view"]["state"]["values"]["token_input"]["plain_text_input-action"]["value"]
    )

    passkey = (
        body["view"]["state"]["values"]["encryption_key_input"]["encryption-action"]["value"]
    )

    if db.methods.get_user(user_id):
       print("user already exists")
       return

    try:
        db.methods.add_user(slack_user_id=user_id, encrypted_token=encrypter.encrypt_token(passkey=passkey, token=token), is_admin=False)
    except Exception as e:
        print(e)

if __name__ == "__main__":
    socket_mode_handler = SocketModeHandler(app=app, app_token=SLACK_APP_TOKEN)
    socket_mode_handler.start()

