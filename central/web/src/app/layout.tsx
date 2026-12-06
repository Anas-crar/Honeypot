import type { Metadata } from "next";
import "./globals.css";
import { SidebarNav } from "@/components/SidebarNav";

export const metadata: Metadata = {
  title: "TRAPSIG Console",
  description: "Adaptive IoT & OT Honeypot Lab Console",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>
        <aside className="sidebar">
          <div className="brand">
            <h1>TRAPSIG</h1>
            <p>Lab Security Console</p>
          </div>
          <div className="nav-label">Operations</div>
          <SidebarNav />
          <div className="sidebar-foot">
            <span className="pulse" />
            Private Lab Only
          </div>
        </aside>
        <main>{children}</main>
      </body>
    </html>
  );
}
