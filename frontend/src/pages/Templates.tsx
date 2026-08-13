import { useEffect, useState, useCallback, useRef } from 'react';
import { useNavigate } from 'react-router-dom';
import { getTemplates } from '../services/api';
import FilterBar from '../components/FilterBar';
import Pagination from '../components/Pagination';
import { severityBadgeClass } from '../utils/format';
import type { TemplateItem } from '../types';

const PAGE_SIZE = 30;

export default function Templates() {
  const navigate = useNavigate();
  const [items, setItems] = useState<TemplateItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [hasIcp, setHasIcp] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const seqRef = useRef(0);

  const fetchData = useCallback(async () => {
    const seq = ++seqRef.current; // 防竞态：过期响应直接丢弃
    setLoading(true);
    setError('');
    try {
      const res = await getTemplates({ limit: PAGE_SIZE, offset, search, severity, has_icp: hasIcp });
      if (seq !== seqRef.current) return;
      setItems(res.items);
      setTotal(res.total);
    } catch (e) {
      if (seq === seqRef.current) {
        setError(e instanceof Error ? e.message : String(e));
      }
    } finally {
      if (seq === seqRef.current) setLoading(false);
    }
  }, [offset, search, severity, hasIcp]);

  // 微任务延迟执行：避免在 effect 体内同步 setState（React 19 lint 规则）
  useEffect(() => { void Promise.resolve().then(fetchData); }, [fetchData]);

  return (
    <div>
      <h2>模板库</h2>

      <FilterBar
        search={search}
        severity={severity}
        hasIcp={hasIcp}
        onSearchChange={v => { setSearch(v); setOffset(0); }}
        onSeverityChange={v => { setSeverity(v); setOffset(0); }}
        onHasIcpChange={v => { setHasIcp(v); setOffset(0); }}
      />

      {error && <p className="text-muted">加载失败: {error}</p>}
      <table className="table">
        <thead>
          <tr>
            <th>模板名称</th>
            <th>级别</th>
            <th className="num">资产数</th>
            <th className="num">命中数</th>
            <th className="num">域名数</th>
            <th className="num">ICP 备案</th>
          </tr>
        </thead>
        <tbody>
          {loading && <tr><td colSpan={6} className="text-muted">加载中...</td></tr>}
          {!loading && items.length === 0 && <tr><td colSpan={6} className="text-muted">暂无数据</td></tr>}
          {items.map(t => (
            <tr key={t.template_id} className="clickable" onClick={() => navigate(`/templates/${t.template_id}`)}>
              <td className="fw-500">{t.name}</td>
              <td><span className={`badge ${severityBadgeClass(t.severity)}`}>{t.severity || '-'}</span></td>
              <td className="num">{t.asset_count}</td>
              <td className="num">{t.hit_count}</td>
              <td className="num">{t.domain_count}</td>
              <td className="num">{t.icp_count}</td>
            </tr>
          ))}
        </tbody>
      </table>

      <Pagination total={total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
    </div>
  );
}
