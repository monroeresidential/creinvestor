import type { SidebarsConfig } from "@docusaurus/plugin-content-docs";

const sidebars: SidebarsConfig = {
  userGuideSidebar: [
    {
      type: "category",
      label: "User Guide",
      collapsed: false,
      items: [
        "user-guide/intro",
        "user-guide/getting-started",
        "user-guide/crm-and-ledger",
        "user-guide/updates-and-documents",
        "user-guide/tax-center-k1",
        "user-guide/investor-portal-and-bank-controls",
        "user-guide/deal-rooms-and-insights",
        "user-guide/waterfalls-calls-distributions",
        "user-guide/mcp-and-webhooks",
      ],
    },
  ],
  developerDocsSidebar: [
    {
      type: "category",
      label: "Developer & Operator Docs",
      collapsed: false,
      items: [
        "developer/architecture",
        "developer/cryptography",
        "developer/security-and-auth",
        "developer/database-schema",
        "developer/api-reference",
        "developer/waterfall-engine",
        "developer/operations",
        "developer/local-development",
      ],
    },
  ],
};

export default sidebars;
