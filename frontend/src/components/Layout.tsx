import { NavLink, Outlet, useNavigate } from 'react-router-dom';
import styles from './Layout.module.css';

export default function Layout() {
  const navigate = useNavigate();

  const handleLogout = () => {
    localStorage.removeItem('escan_jwt');
    navigate('/login');
  };

  return (
    <div className={styles.wrapper}>
      <aside className={styles.sidebar}>
        <div className={styles.logo}>eScan</div>
        <nav className={styles.nav}>
          <NavLink to="/" end className={({ isActive }) => isActive ? styles.active : ''}>
            仪表盘
          </NavLink>
          <NavLink to="/templates" className={({ isActive }) => isActive ? styles.active : ''}>
            模板库
          </NavLink>
          <NavLink to="/scan" className={({ isActive }) => isActive ? styles.active : ''}>
            扫描任务
          </NavLink>
          <NavLink to="/vulnerabilities" className={({ isActive }) => isActive ? styles.active : ''}>
            漏洞概览
          </NavLink>
          <NavLink to="/proxy" className={({ isActive }) => isActive ? styles.active : ''}>
            代理池
          </NavLink>
          <NavLink to="/config" className={({ isActive }) => isActive ? styles.active : ''}>
            配置
          </NavLink>
        </nav>
        <div style={{ marginTop: 'auto', padding: '12px 20px' }}>
          <button
            onClick={handleLogout}
            style={{
              width: '100%', padding: '8px 0', borderRadius: 6, border: 'none',
              background: 'transparent', color: 'var(--text-secondary, #9ca3af)',
              cursor: 'pointer', fontSize: 13,
            }}
          >
            退出登录
          </button>
        </div>
      </aside>
      <main className={styles.main}>
        <Outlet />
      </main>
    </div>
  );
}
