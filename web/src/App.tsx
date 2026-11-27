import { lazy, Suspense } from "react";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { ReauthDialog } from "@/components/ReauthDialog";
import { Skeleton } from "@/components/ui/skeleton";
import { ToastProvider } from "@/components/ui/toast";
import { AuthProvider } from "@/lib/auth";
import { getBasePath } from "@/lib/base";
import { I18nProvider } from "@/lib/i18n";
import { ThemeProvider } from "@/lib/theme";
import { AccountLayout } from "@/pages/account/AccountLayout";
import { SettingsPage as AccountSettingsPage } from "@/pages/account/SettingsPage";
import { WelcomePage } from "@/pages/account/WelcomePage";

const AdminLayout = lazy(() =>
  import("@/pages/admin/AdminLayout").then((m) => ({ default: m.AdminLayout }))
);
const DashboardPage = lazy(() =>
  import("@/pages/admin/DashboardPage").then((m) => ({ default: m.DashboardPage }))
);
const UsersPage = lazy(() =>
  import("@/pages/admin/UsersPage").then((m) => ({ default: m.UsersPage }))
);
const UserDetailPage = lazy(() =>
  import("@/pages/admin/UserDetailPage").then((m) => ({ default: m.UserDetailPage }))
);
const GroupsPage = lazy(() =>
  import("@/pages/admin/GroupsPage").then((m) => ({ default: m.GroupsPage }))
);
const InvitationsPage = lazy(() =>
  import("@/pages/admin/InvitationsPage").then((m) => ({ default: m.InvitationsPage }))
);
const ClientsPage = lazy(() =>
  import("@/pages/admin/ClientsPage").then((m) => ({ default: m.ClientsPage }))
);
const ClientDetailPage = lazy(() =>
  import("@/pages/admin/ClientDetailPage").then((m) => ({ default: m.ClientDetailPage }))
);
const AppearancePage = lazy(() =>
  import("@/pages/admin/AppearancePage").then((m) => ({ default: m.AppearancePage }))
);
const MailPage = lazy(() =>
  import("@/pages/admin/MailPage").then((m) => ({ default: m.MailPage }))
);
const IntegrationsPage = lazy(() =>
  import("@/pages/admin/IntegrationsPage").then((m) => ({ default: m.IntegrationsPage }))
);
const AuditPage = lazy(() =>
  import("@/pages/admin/AuditPage").then((m) => ({ default: m.AuditPage }))
);
const AdminSettingsPage = lazy(() =>
  import("@/pages/admin/SettingsPage").then((m) => ({ default: m.SettingsPage }))
);

function PageFallback() {
  return (
    <div className="mx-auto max-w-5xl space-y-4 p-6">
      <Skeleton className="h-10 w-48 rounded-lg" />
      <Skeleton className="h-44 w-full rounded-2xl" />
    </div>
  );
}

export function App() {
  return (
    <ThemeProvider>
      <I18nProvider>
        <ToastProvider>
          <AuthProvider>
            <ReauthDialog />
            <BrowserRouter basename={getBasePath() || "/"}>
              <Suspense fallback={<PageFallback />}>
                <Routes>
                  <Route element={<AccountLayout />}>
                    <Route index element={<WelcomePage />} />
                    <Route path="welcome" element={<WelcomePage />} />
                    <Route path="settings" element={<AccountSettingsPage />} />
                  </Route>

                  <Route path="admin" element={<AdminLayout />}>
                    <Route index element={<DashboardPage />} />
                    <Route path="identities" element={<UsersPage />} />
                    <Route path="identities/:id" element={<UserDetailPage />} />
                    <Route path="groups" element={<GroupsPage />} />
                    <Route path="invitations" element={<InvitationsPage />} />
                    <Route path="clients" element={<ClientsPage />} />
                    <Route path="clients/:id" element={<ClientDetailPage />} />
                    <Route path="appearance" element={<AppearancePage />} />
                    <Route path="mail" element={<MailPage />} />
                    <Route path="integrations" element={<IntegrationsPage />} />
                    <Route path="audit" element={<AuditPage />} />
                    <Route path="settings" element={<AdminSettingsPage />} />
                    <Route path="*" element={<Navigate replace to="/admin" />} />
                  </Route>

                  <Route path="*" element={<Navigate replace to="/" />} />
                </Routes>
              </Suspense>
            </BrowserRouter>
          </AuthProvider>
        </ToastProvider>
      </I18nProvider>
    </ThemeProvider>
  );
}
export default App;
