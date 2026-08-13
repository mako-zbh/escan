import { createContext, useContext } from 'react';
import { toast } from 'sonner';

/** Toast 上下文（sonner 适配层：保留既有 useToast 调用接口） */

export interface ToastCtx {
  showToast: (message: string, type?: 'success' | 'error' | 'info') => void;
}

export const ToastContext = createContext<ToastCtx>({
  showToast: (message, type = 'info') => {
    if (type === 'success') toast.success(message);
    else if (type === 'error') toast.error(message);
    else toast.info(message);
  },
});

export function useToast(): ToastCtx {
  return useContext(ToastContext);
}
