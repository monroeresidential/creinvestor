import { themes as prismThemes } from "prism-react-renderer";
import type { Config } from "@docusaurus/types";
import type * as Preset from "@docusaurus/preset-classic";

const config: Config = {
  title: "CREInvestor",
  tagline:
    "Open-source, single-tenant CRE sponsor CRM, investor portal, encrypted K-1 vault, deal rooms & waterfall engine built 100% on Cloudflare.",
  favicon: "img/logo.svg",

  url: "https://monroeresidential.github.io",
  baseUrl: "/creinvestor/",

  organizationName: "monroeresidential",
  projectName: "creinvestor",

  onBrokenLinks: "throw",
  markdown: {
    hooks: {
      onBrokenMarkdownLinks: "warn",
    },
  },

  i18n: {
    defaultLocale: "en",
    locales: ["en"],
  },

  presets: [
    [
      "classic",
      {
        docs: {
          sidebarPath: "./sidebars.ts",
          editUrl: "https://github.com/monroeresidential/creinvestor/tree/main/website/",
        },
        blog: false,
        theme: {
          customCss: "./src/css/custom.css",
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    colorMode: {
      defaultMode: "dark",
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: "CREInvestor",
      logo: {
        alt: "CREInvestor Logo",
        src: "img/logo.svg",
      },
      items: [
        {
          type: "docSidebar",
          sidebarId: "userGuideSidebar",
          position: "left",
          label: "User Guide",
        },
        {
          type: "docSidebar",
          sidebarId: "developerDocsSidebar",
          position: "left",
          label: "Developer Docs",
        },
        {
          href: "https://deploy.workers.cloudflare.com/?url=https://github.com/monroeresidential/creinvestor",
          label: "Deploy to Cloudflare",
          position: "right",
        },
        {
          href: "https://github.com/monroeresidential/creinvestor",
          label: "GitHub",
          position: "right",
        },
      ],
    },
    footer: {
      style: "dark",
      links: [
        {
          title: "User Guide",
          items: [
            { label: "Getting Started & Deploy", to: "/docs/user-guide/getting-started" },
            { label: "Investor CRM & Ledger", to: "/docs/user-guide/crm-and-ledger" },
            { label: "K-1 Tax Center", to: "/docs/user-guide/tax-center-k1" },
            { label: "Waterfalls & Distributions", to: "/docs/user-guide/waterfalls-calls-distributions" },
          ],
        },
        {
          title: "Developer & Operator Docs",
          items: [
            { label: "Architecture & Bindings", to: "/docs/developer/architecture" },
            { label: "Cryptography & Test Vectors", to: "/docs/developer/cryptography" },
            { label: "API, OAuth MCP & Webhooks", to: "/docs/developer/api-reference" },
            { label: "Operations & Key Rotation", to: "/docs/developer/operations" },
          ],
        },
        {
          title: "Project",
          items: [
            { label: "GitHub Repository", href: "https://github.com/monroeresidential/creinvestor" },
            {
              label: "Deploy to Cloudflare",
              href: "https://deploy.workers.cloudflare.com/?url=https://github.com/monroeresidential/creinvestor",
            },
            { label: "Security & Threat Model", to: "/docs/developer/security-and-auth" },
          ],
        },
      ],
      copyright: `Copyright © ${new Date().getFullYear()} CREInvestor Contributors. Built with Docusaurus.`,
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ["bash", "json", "sql", "http"],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
