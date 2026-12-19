import json
import logging

from helpers import get_manifest

logger = logging.getLogger(__name__)


class RenderTemplate:

    def __init__(self, client):
        self.client = client
        self.wiped_bot_manifest = get_manifest("wiped")

    def render_view(self, user_id, view):
        try:
            self.client.views_publish(
                user_id=user_id,
                view=view
            )
        except Exception as e:
            logger.error(f"Error publishing view: {e}")

    def render_home_tab(self, status=None):
        blocks = [
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": "Welcome to Wipey! Submit your user token below, then run `/wipey <number>` in any conversation to delete that many of your recent messages."
                }
            },
        ]

        if status:
            blocks.append({
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": status
                }
            })

        blocks += [
            {
                "type": "input",
                "block_id": "token_input",
                "element": {
                    "type": "plain_text_input",
                    "action_id": "plain_text_input-action"
                },
                "label": {
                    "type": "plain_text",
                    "text": "User Token",
                },
            },
            {
                "type": "actions",
                "elements": [
                    {
                        "type": "button",
                        "text": {
                            "type": "plain_text",
                            "text": "Submit Token",
                        },
                        "value": "submit_token",
                        "action_id": "submit_token"
                    }
                ]
            },
            {
                "type": "section",
                "text": {
                    "type": "mrkdwn",
                    "text": f"*App Manifest*\n```{json.dumps(self.wiped_bot_manifest, indent=4)}```"
                }
            },
        ]

        return {
            "type": "home",
            "blocks": blocks
        }
