---
layout: home
hero:
  name: Wormdrive
  text: Your code, on all your machines
  tagline: Save a file on one and it's on the others in well under a second. Encrypted end to end, with no server in between.
  image:
    src: /icon.png
    alt: The Wormdrive icon, a wormhole
  actions:
    - theme: brand
      text: Get started
      link: /guide/getting-started
    - theme: alt
      text: How it works
      link: /internals/architecture
features:
  - title: Skips the junk
    details: node_modules, target and other build output never sync. Your .gitignore is respected, but .env files still come along.
    link: /guide/ignoring-files
  - title: Syncs git safely
    details: Branches, stashes and uncommitted work move with you. If history diverges, both sides are kept.
    link: /guide/git
  - title: Direct between devices
    details: Over your local network, your tailnet or the internet. No account needed.
    link: /guide/networks
  - title: Works while they're off
    details: An always-on machine can pass changes along without being able to read them.
    link: /guide/blind-peers
  - title: Keeps old versions
    details: Whatever sync replaces or deletes stays in the trash for 30 days.
    link: /guide/conflicts-and-restore
  - title: Post-quantum encryption
    details: Traffic recorded today can't be decrypted later by a quantum computer.
    link: /internals/security
---
