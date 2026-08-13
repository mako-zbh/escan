import { createContext, useContext } from 'react';

/** Toast 上下文（独立文件：与组件分离以满足 react-refresh 单组件导出约束） */

export interface ToastCtx {
  showToast: (message: string, type?: 'success' | 'error' | 'info') => void;
}

export const ToastContext = createContext<ToastCtx>({ showToast: () => {} });

export function useToast(): ToastCtx {
  return useContext(ToastContext);
}
