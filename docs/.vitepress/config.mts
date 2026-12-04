import { defineConfig } from 'vitepress'

const repo = 'https://github.com/jayson-clark/wormdrive'

export default defineConfig({
  title: 'Wormdrive',
  description: 'Fast, end-to-end encrypted, peer-to-peer file sync for developers',
  // Served at jayson-clark.github.io/wormdrive/.
  base: '/wormdrive/',
  cleanUrls: true,
  head: [['link', { rel: 'icon', href: '/wormdrive/icon.png' }]],
  markdown: { languageAlias: { gitignore: 'ini' } },
  themeConfig: {
    logo: '/icon.png',
    search: { provider: 'local' },
    socialLinks: [{ icon: 'github', link: repo }],
    editLink: { pattern: `${repo}/edit/main/docs/:path` },
    outline: [2, 3],
    nav: [
      { text: 'Guide', link: '/guide/getting-started', activeMatch: '/guide/' },
      { text: 'Reference', link: '/reference/cli', activeMatch: '/reference/' },
      { text: 'Internals', link: '/internals/architecture', activeMatch: '/internals/' },
    ],
    sidebar: [
      {
        text: 'Guide',
        items: [
          { text: 'Getting started', link: '/guide/getting-started' },
          { text: 'Ignoring files', link: '/guide/ignoring-files' },
          { text: 'Git repositories', link: '/guide/git' },
          { text: 'Conflicts and old versions', link: '/guide/conflicts-and-restore' },
          { text: 'Networks and Tailscale', link: '/guide/networks' },
          { text: 'Blind peers', link: '/guide/blind-peers' },
          { text: 'Lost devices and recovery', link: '/guide/lost-devices' },
        ],
      },
      {
        text: 'Reference',
        items: [
          { text: 'Commands', link: '/reference/cli' },
          { text: 'Configuration', link: '/reference/configuration' },
        ],
      },
      {
        text: 'Internals',
        collapsed: true,
        items: [
          { text: 'Architecture', link: '/internals/architecture' },
          { text: 'Ignore engine', link: '/internals/ignore-engine' },
          { text: 'Change detection', link: '/internals/change-detection' },
          { text: 'Sync model', link: '/internals/sync-model' },
          { text: 'Networking', link: '/internals/networking' },
          { text: 'Security & cryptography', link: '/internals/security' },
          { text: 'Git handling', link: '/internals/git' },
          { text: 'App and background service', link: '/internals/service' },
        ],
      },
      {
        text: 'Development',
        collapsed: true,
        items: [
          { text: 'Roadmap', link: '/development/roadmap' },
          { text: 'Decisions', link: '/development/decisions' },
          { text: 'Milestone log', link: '/development/milestones' },
          { text: 'CI and releases', link: '/development/releases' },
        ],
      },
    ],
  },
})
