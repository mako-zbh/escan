import { useState, type FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { useToast } from '../components/toastContext';
import { login } from '../services/api';

export default function Login() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!password) {
      showToast('请输入密码', 'error');
      return;
    }
    setLoading(true);
    try {
      const res = await login(username, password);
      localStorage.setItem('escan_jwt', res.token);
      showToast('登录成功', 'success');
      navigate('/');
    } catch (err) {
      showToast(`登录失败: ${err instanceof Error ? err.message : err}`, 'error');
    }
    setLoading(false);
  };

  return (
    <div style={{
      display: 'flex', justifyContent: 'center', alignItems: 'center',
      minHeight: '100vh', background: 'var(--bg-base, #0f1117)',
    }}>
      <form onSubmit={handleSubmit} style={{
        width: 360, padding: 32, borderRadius: 12,
        background: 'var(--bg-card, #1a1d27)',
        boxShadow: '0 8px 32px rgba(0,0,0,0.3)',
      }}>
        <h1 style={{ textAlign: 'center', marginBottom: 24, color: 'var(--text-primary, #e4e6eb)' }}>
          eScan 登录
        </h1>
        <div style={{ marginBottom: 16 }}>
          <label style={{ display: 'block', marginBottom: 6, fontSize: 13, color: 'var(--text-secondary, #9ca3af)' }}>
            用户名
          </label>
          <input
            type="text"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            style={inputStyle}
            autoComplete="username"
          />
        </div>
        <div style={{ marginBottom: 24 }}>
          <label style={{ display: 'block', marginBottom: 6, fontSize: 13, color: 'var(--text-secondary, #9ca3af)' }}>
            密码
          </label>
          <input
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            style={inputStyle}
            autoComplete="current-password"
            autoFocus
          />
        </div>
        <button
          type="submit"
          disabled={loading}
          style={{
            width: '100%', padding: '10px 0', borderRadius: 6, border: 'none',
            background: loading ? '#555' : 'var(--accent, #3b82f6)',
            color: '#fff', fontSize: 15, cursor: loading ? 'not-allowed' : 'pointer',
          }}
        >
          {loading ? '登录中...' : '登录'}
        </button>
      </form>
    </div>
  );
}

const inputStyle: React.CSSProperties = {
  width: '100%', padding: '10px 12px', borderRadius: 6,
  border: '1px solid var(--border, #2a2d37)',
  background: 'var(--bg-input, #0f1117)', color: 'var(--text-primary, #e4e6eb)',
  fontSize: 14, boxSizing: 'border-box',
};
