import type { ReactNode } from "react";
import Link from "@docusaurus/Link";
import useDocusaurusContext from "@docusaurus/useDocusaurusContext";
import Layout from "@theme/Layout";

const FEATURES = [
  {
    title: "For CRE Sponsors & Investors",
    description:
      "Step-by-step guides for CRM & multi-entity profiles, encrypted K-1 delivery, CPA access, 506(b)/506(c) deal rooms, LP passkeys, bank fraud controls, waterfalls, capital calls, and distribution batches.",
    to: "/docs/user-guide/intro",
    cta: "Read User Guide →",
  },
  {
    title: "For Developers & Operators",
    description:
      "Deep technical reference covering Cloudflare Workers/D1/R2/Queues/DO architecture, CREE v1 AES-256-GCM envelope encryption, OpenSSL test vectors, RBAC policy manifests, OAuth 2.1 PKCE MCP, and key rotation.",
    to: "/docs/developer/architecture",
    cta: "Read Developer Docs →",
  },
  {
    title: "One-Click Single-Tenant Deploy",
    description:
      "Each real estate sponsor deploys their own isolated CREInvestor instance on their own Cloudflare account — zero shared multi-tenant database holding investor TINs or K-1 tax returns.",
    to: "/docs/user-guide/getting-started",
    cta: "Deployment Guide →",
  },
];

export default function Home(): ReactNode {
  const { siteConfig } = useDocusaurusContext();
  return (
    <Layout title={siteConfig.title} description={siteConfig.tagline}>
      <header className="heroBanner">
        <div className="container">
          <h1 className="hero__title">{siteConfig.title}</h1>
          <p className="hero__subtitle">{siteConfig.tagline}</p>
          <div className="heroButtons">
            <Link className="button button--primary button--lg" to="/docs/user-guide/intro">
              User Guide
            </Link>
            <Link className="button button--secondary button--lg" to="/docs/developer/architecture">
              Developer Docs
            </Link>
            <Link
              className="button button--outline button--primary button--lg"
              href="https://deploy.workers.cloudflare.com/?url=https://github.com/monroeresidential/creinvestor"
            >
              Deploy to Cloudflare
            </Link>
          </div>
        </div>
      </header>
      <main className="container">
        <section className="featureGrid">
          {FEATURES.map((f) => (
            <div key={f.title} className="featureCard">
              <h3>{f.title}</h3>
              <p>{f.description}</p>
              <Link to={f.to}>{f.cta}</Link>
            </div>
          ))}
        </section>
      </main>
    </Layout>
  );
}
