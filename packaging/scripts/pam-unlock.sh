#!/bin/sh
# pam_exec helper. PAM places the login password in PAM_AUTHTOK when expose_authtok is set.
export PYTHONPATH="/usr/lib/cyberdeck-passwords${PYTHONPATH:+:$PYTHONPATH}"
exec /usr/bin/python3 -m cyberdeck_passwords.pam_helper
