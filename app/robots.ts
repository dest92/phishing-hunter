import type { MetadataRoute } from 'next';

/** Never index a panel that lists live phishing infrastructure. */
export default function robots(): MetadataRoute.Robots {
  return {
    rules: [{ userAgent: '*', disallow: '/' }],
  };
}
