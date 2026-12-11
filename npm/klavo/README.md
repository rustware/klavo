# Klavo

Team secrets in your repository, encrypted with [SOPS](https://getsops.io)
and unlocked by the SSH agent of your password manager.

```sh
npm i -g @klavo/cli   # or run it once with: npx @klavo/cli
```

This package holds a small launcher. The Klavo program itself comes from
the package for your platform (`@klavo/darwin-arm64`, `@klavo/linux-x64`
and so on), which npm installs with it.

Docs: <https://klavo.dev>. Source: <https://github.com/rustware/klavo>.
