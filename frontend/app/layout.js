import "./globals.css";

export const metadata = {
  title: {
    default: "XAVFSIZ QALQON AI",
    template: "%s | XAVFSIZ QALQON AI",
  },
  description: "Evidence-first AI Security Platform for practical digital safety checks.",
  applicationName: "XAVFSIZ QALQON AI",
  robots: { index: true, follow: true },
};

export default function RootLayout({ children }) {
  return (
    <html lang="uz" suppressHydrationWarning>
      <body>{children}</body>
    </html>
  );
}
