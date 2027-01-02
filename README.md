# Wipey
Wipey is a slack bot for PURGING a bunch of your slack messages at once.

# How to set up
- go to https://api.slack.com/apps and create a new app (the app home tab shows a ready-to-paste manifest with the right scopes)
- go to oauth & permissions and add these user token scopes: `channels:history`, `groups:history`, `im:history`, `mpim:history`, `chat:write`
- install the app to your workspace and copy the user oauth token
- open the app home tab, paste the token, choose a passkey, and press "submit token"


# How the token is kept
Your token is encrypted using Fernet as soon as it gets submitted and only the ciphertext is stored in the db.

# How to use
- after setting it up, go to a channel where you want to purge your messages
- use this command ```/wipey <number | all | thread_link | thread_ts >```
- use ```/wipey help``` to show the usage text
- use ```/wipey disconnect``` to remove your token from wipey


# Testing Channel
[Slack Channel Link](https://hackclub.enterprise.slack.com/archives/C0CUXBCS7HC)
