// @ts-check
import casoonPages from '@casoon/pages-theme';
import { defineConfig } from 'astro/config';

// Project page: https://casoon.github.io/judge/ — `base` is the GitHub Pages path.
export default defineConfig({
  site: 'https://casoon.github.io/judge',
  base: '/judge/',
  integrations: [
    casoonPages({
      name: 'judge',
      casoon: { path: '/tool-engineering/', label: 'Tool Engineering' },
      description:
        'Deterministic workspace analysis for Rust: duplicate code, dead public APIs, complexity hotspots, CI baselines, Kani assurance, and crates.io publish checks.',
      tagline: 'Workspace analysis, CI baselines & assurance for Rust',
      repo: 'casoon/judge',
      license: 'BUSL-1.1',
      packages: [
        { label: 'crates.io', href: 'https://crates.io/crates/cargo-judge' },
        { label: 'docs.rs', href: 'https://docs.rs/cargo-judge' },
      ],
      mdxComponents: './src/mdx-components.ts',
      docsGroups: {
        'getting-started': 'Getting started',
        guides: 'Guides',
        reference: 'Reference',
      },
    }),
  ],
});
