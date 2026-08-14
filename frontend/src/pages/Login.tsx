import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { useMutation } from '@tanstack/react-query';
import { useToast } from '../components/toastContext';
import { login } from '../services/api';
import { Button } from '@/components/ui/button';
import {
  Card, CardHeader, CardTitle, CardDescription, CardContent,
} from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { ShieldHalf, User, Lock, Loader2 } from 'lucide-react';

export default function Login() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');

  const loginM = useMutation({
    mutationFn: ({ u, p }: { u: string; p: string }) => login(u, p),
  });

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password) {
      showToast('请输入密码', 'error');
      return;
    }
    try {
      const res = await loginM.mutateAsync({ u: username, p: password });
      localStorage.setItem('escan_jwt', res.token);
      showToast('登录成功', 'success');
      navigate('/');
    } catch (err) {
      showToast(`登录失败: ${err instanceof Error ? err.message : err}`, 'error');
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-gradient-to-br from-background via-background to-muted/50 p-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="items-center text-center">
          <div className="mx-auto flex size-12 items-center justify-center rounded-xl bg-primary/10 text-primary">
            <ShieldHalf className="size-6" />
          </div>
          <CardTitle className="text-2xl">eScan</CardTitle>
          <CardDescription>漏洞扫描工具链</CardDescription>
        </CardHeader>
        <CardContent>
          <form onSubmit={handleSubmit} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="username">用户名</Label>
              <div className="relative">
                <User className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  id="username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  className="pl-8"
                />
              </div>
            </div>
            <div className="space-y-2">
              <Label htmlFor="password">密码</Label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-2.5 top-1/2 size-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  id="password"
                  type="password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  autoFocus
                  className="pl-8"
                />
              </div>
            </div>
            <Button type="submit" disabled={loginM.isPending} className="w-full">
              {loginM.isPending && <Loader2 className="size-4 animate-spin" />}
              {loginM.isPending ? '登录中...' : '登录'}
            </Button>
          </form>
        </CardContent>
      </Card>
    </div>
  );
}
