import starlight from "@astrojs/starlight"
import { defineConfig } from "astro/config"
import { vaultDark, vaultLight } from "./src/themes/vault.mjs"

export default defineConfig({
  site: "https://jpowersdev.github.io",
  base: "/effect-permission",
  integrations: [
    starlight({
      title: "effect-permission",
      description: "Authorization for Effect. Rules you can compose, enforce, and audit.",
      favicon: "/favicon.svg",
      logo: {
        light: "../assets/logo.svg",
        dark: "../assets/logo-dark.svg"
      },
      head: [
        {
          tag: "meta",
          attrs: {
            property: "og:image",
            content: "https://jpowersdev.github.io/effect-permission/social-preview.png"
          }
        },
        {
          tag: "meta",
          attrs: {
            property: "og:image:alt",
            content: "effect-permission: Authorization for Effect. Rules you can compose, enforce, and audit."
          }
        },
        {
          tag: "meta",
          attrs: {
            name: "twitter:card",
            content: "summary_large_image"
          }
        },
        {
          tag: "meta",
          attrs: {
            name: "twitter:image",
            content: "https://jpowersdev.github.io/effect-permission/social-preview.png"
          }
        }
      ],
      customCss: ["./src/styles/theme.css"],
      expressiveCode: {
        themes: [vaultDark, vaultLight],
        styleOverrides: {
          borderRadius: "0.625rem"
        }
      },
      components: {
        SiteTitle: "./src/components/SiteTitle.astro",
        Header: "./src/components/Header.astro",
        Footer: "./src/components/Footer.astro"
      },
      social: [{ icon: "github", label: "GitHub", href: "https://github.com/jpowersdev/effect-permission" }],
      editLink: { baseUrl: "https://github.com/jpowersdev/effect-permission/edit/main/site/" },
      sidebar: [
        { label: "Guides", items: ["getting-started", { autogenerate: { directory: "guides" } }] },
        { label: "API reference", items: [{ autogenerate: { directory: "api" } }] }
      ]
    })
  ],
  vite: {
    server: { fs: { allow: [".."] } }
  }
})
