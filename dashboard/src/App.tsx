import { Navigate, Route, Routes } from "react-router-dom";
import { useAuth } from "./auth/AuthContext";
import { Layout } from "./components/Layout";
import { Login } from "./pages/Login";
import { Overview } from "./pages/Overview";
import { RepoDetail } from "./pages/RepoDetail";
import { Repositories } from "./pages/Repositories";
import { ScanDetail } from "./pages/ScanDetail";

export function App() {
  const { authenticated } = useAuth();
  if (!authenticated) return <Login />;
  return (
    <Routes>
      <Route element={<Layout />}>
        <Route index element={<Overview />} />
        <Route path="repositories" element={<Repositories />} />
        <Route path="repositories/:repoId" element={<RepoDetail />} />
        <Route path="scans/:scanId" element={<ScanDetail />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}
