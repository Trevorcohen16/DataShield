import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "DataShield",
  description: "Privacy protection for applications and AI workflows."
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <html lang="en"><body>{children}</body></html>;
}