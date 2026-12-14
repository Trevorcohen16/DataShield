import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: {
    default: "DataShield | Privacy Platform",
    template: "%s | DataShield",
  },
  description:
    "A developer-first privacy layer for inspecting and anonymizing sensitive data before it reaches external services and AI workflows.",
  applicationName: "DataShield",
  themeColor: "#f7f9fc",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
