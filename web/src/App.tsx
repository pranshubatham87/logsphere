import { Navigate, Route, Routes } from "react-router-dom";
import { AcceptInvitationPage, ForgotPasswordPage, LoginPage, RegisterPage, ResetPasswordPage, VerifyEmailPage } from "./pages/AuthPages";
import { SecurityPage } from "./pages/AccountPages";
import { AlertHistoryPage, AlertsPage, DestinationsPage, SavedSearchesPage } from "./pages/AlertPages";
import { ExplorerPage } from "./pages/Explorer";
import { AppLayout, Home, RequireAuth } from "./pages/Layout";
import { AuditPage, MembersPage, ProjectsPage } from "./pages/OrgPages";
import { ApiKeysPage, MappingsPage, ProjectLayout, SettingsPage, UsagePage } from "./pages/ProjectPages";

function NotFound() {
  return (
    <main>
      <h1>Page not found</h1>
      <p>
        <a href="/">Go to the dashboard</a>
      </p>
    </main>
  );
}

export function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/register" element={<RegisterPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
      <Route path="/accept-invitation" element={<AcceptInvitationPage />} />
      <Route path="/verify-email" element={<VerifyEmailPage />} />
      <Route element={<RequireAuth />}>
        <Route path="/" element={<AppLayout />}>
          <Route index element={<Home />} />
        </Route>
        <Route path="/account" element={<AppLayout />}>
          <Route path="security" element={<SecurityPage />} />
        </Route>
        <Route path="/o/:orgId" element={<AppLayout />}>
          <Route path="projects" element={<ProjectsPage />} />
          <Route path="members" element={<MembersPage />} />
          <Route path="audit" element={<AuditPage />} />
          <Route path="p/:projectId" element={<ProjectLayout />}>
            <Route index element={<Navigate to="explorer" replace />} />
            <Route path="explorer" element={<ExplorerPage />} />
            <Route path="searches" element={<SavedSearchesPage />} />
            <Route path="keys" element={<ApiKeysPage />} />
            <Route path="mappings" element={<MappingsPage />} />
            <Route path="usage" element={<UsagePage />} />
            <Route path="alerts" element={<AlertsPage />} />
            <Route path="alerts/:alertId/history" element={<AlertHistoryPage />} />
            <Route path="destinations" element={<DestinationsPage />} />
            <Route path="settings" element={<SettingsPage />} />
          </Route>
        </Route>
      </Route>
      <Route path="*" element={<NotFound />} />
    </Routes>
  );
}
