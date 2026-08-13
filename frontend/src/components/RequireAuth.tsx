import type { ReactNode } from 'react';
import { Navigate, useLocation } from 'react-router-dom';

/** 本地解码 JWT payload 并检查过期（解析失败时交给后端 401 兜底） */
function isTokenExpired(token: string): boolean {
  try {
    const payloadPart = token.split('.')[1];
    if (!payloadPart) return false;
    const payload: { exp?: number } = JSON.parse(atob(payloadPart));
    return typeof payload.exp === 'number' && payload.exp * 1000 <= Date.now();
  } catch {
    return false;
  }
}

/**
 * 路由守卫：未登录 / token 已过期时重定向到 /login。
 * 检查 localStorage 中的 JWT token（本地先验过期，接口 401 仍兜底）。
 */
export default function RequireAuth({ children }: { children: ReactNode }) {
  const location = useLocation();
  const token = localStorage.getItem('escan_jwt');

  if (!token || isTokenExpired(token)) {
    localStorage.removeItem('escan_jwt');
    return <Navigate to="/login" state={{ from: location }} replace />;
  }

  return <>{children}</>;
}
