import type { Metadata } from "next";
import "./globals.scss";
import { Footer } from "@/components/Footer";
import { Navbar } from "@/components/Navbar";

export const metadata: Metadata = {
  title: "Cloak — Reversible PII/Secret Vault & Prompt-Injection Sanitizer",
  description:
    "Zero-trust LLM boundary proxy with scoped Redis Lua placeholder tokenization, prompt-injection stripping, and lossless return-wire re-hydration.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>
        <Navbar />
        <main>{children}</main>
        <Footer />
      </body>
    </html>
  );
}