import { BrowserRouter, Routes, Route } from 'react-router-dom';
import { Toaster } from '@/components/ui/sonner';
import { TooltipProvider } from '@/components/ui/tooltip';
import Layout from './components/Layout';
import RequireAuth from './components/RequireAuth';
import Login from './pages/Login';
import Dashboard from './pages/Dashboard';
import Templates from './pages/Templates';
import TemplateDetailPage from './pages/TemplateDetail';
import Scan from './pages/Scan';
import Vulnerabilities from './pages/Vulnerabilities';
import Proxy from './pages/Proxy';
import Settings from './pages/Settings';
import AssetLibrary from './pages/AssetLibrary';
import AssetDetailPage from './pages/AssetDetail';
import Intel from './pages/Intel';

export default function App() {
  return (
    <TooltipProvider delayDuration={200}>
      <BrowserRouter>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<RequireAuth><Layout /></RequireAuth>}>
            <Route path="/" element={<Dashboard />} />
            <Route path="/templates" element={<Templates />} />
            <Route path="/templates/:id" element={<TemplateDetailPage />} />
            <Route path="/scan" element={<Scan />} />
            <Route path="/assets" element={<AssetLibrary />} />
            <Route path="/assets/:host/:port" element={<AssetDetailPage />} />
            <Route path="/vulnerabilities" element={<Vulnerabilities />} />
            <Route path="/intel" element={<Intel />} />
            <Route path="/proxy" element={<Proxy />} />
            <Route path="/settings" element={<Settings />} />
          </Route>
        </Routes>
        <Toaster position="bottom-right" theme="dark" richColors />
      </BrowserRouter>
    </TooltipProvider>
  );
}
