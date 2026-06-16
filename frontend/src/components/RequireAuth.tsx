import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';

/**
 * 路由守卫：未登录时重定向到 /login。
 * 检查 localStorage 中的 JWT token。
 */
export default function RequireAuth({ children }: { children: ReactNode }) {
  const location = useLocation();
  const token = localStorage.getItem('escan_jwt');

  if (!token) {
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  return <>{children}</>;
}
