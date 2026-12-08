---
title: Klavo documentation
description: How to set up Klavo, work with it as a team, and keep your secrets safe.
slug: docs
---

Klavo keeps your team's secrets encrypted in your git repository with SOPS and age. Each person's key comes from their password manager, which asks for Touch ID or Windows Hello every time it's used. These pages explain how to set it up, how to work with it as a team, and what it does to keep your secrets safe.

> [!NOTE]
> Klavo isn't released yet. These docs describe version 0.1.

- [Getting started](getting-started.md): install Klavo, set up a key, and encrypt your first secret.
- [How Klavo works](concepts.md): keys, people, machines, groups, and what lands in your repo.
- [Working as a team](team.md): onboarding by pull request, groups, and removing people.
- [Running your app](run.md): how `klavo run` turns secrets into environment variables.
- [Command reference](commands.md): every command and flag.
- [Machines and CI](ci.md): keys for CI and clusters, and a sync check for pull requests.
- [Adopting an existing `.sops.yaml`](existing-sops.md): using Klavo in a repo that already uses SOPS.
- [Recovery](recovery.md): new laptops, lost keys, and leaked machine keys.
- [Security model](security.md): what Klavo protects, what it trusts, and how to report a problem.
