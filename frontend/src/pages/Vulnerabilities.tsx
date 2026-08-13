import { useEffect, useState, useCallback, useRef } from 'react';
import { getVulnerabilities, downloadVulnerabilitiesExport } from '../services/api';
import FilterBar from '../components/FilterBar';
import Pagination from '../components/Pagination';
import { severityBadgeClass, formatDateTime } from '../utils/format';
import type { VulnerabilityItem } from '../types';

const PAGE_SIZE = 40;

export default function Vulnerabilities() {
  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [search, setSearch] = useState('');
  const [severity, setSeverity] = useState('');
  const [hasIcp, setHasIcp] = useState('');
  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [error, setError] = useState('');
  const seqRef = useRef(0);

  const fetchData = useCallback(async () => {
    const seq = ++seqRef.current; // 防竞态：过期响应直接丢弃
    setLoading(true);
    setError('');
    try {
      const res = await getVulnerabilities({ limit: PAGE_SIZE, offset, search, severity, has_icp: hasIcp });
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

  const handleExport = async () => {
    setExporting(true);
    try {
      await downloadVulnerabilitiesExport({ severity, search, has_icp: hasIcp });
    } catch (e) {
      window.alert(`导出失败: ${e instanceof Error ? e.message : String(e)}`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div>
      <div className="page-header">
        <h2>漏洞概览</h2>
        <button
          type="button"
          className="btn btn-primary"
          onClick={handleExport}
          disabled={exporting}
        >
          {exporting ? '导出中...' : '导出 CSV'}
        </button>
      </div>

      <FilterBar
        search={search}
        severity={severity}
        hasIcp={hasIcp}
        onSearchChange={v => { setSearch(v); setOffset(0); }}
        onSeverityChange={v => { setSeverity(v); setOffset(0); }}
        onHasIcpChange={v => { setHasIcp(v); setOffset(0); }}
      />

      {error && <p className="text-muted">加载失败: {error}</p>}

      <div className="scroll-table">
        <table className="table">
          <thead>
            <tr>
              <th>漏洞名称</th>
              <th>级别</th>
              <th>资产 URL</th>
              <th>ICP 域名</th>
              <th>备案号</th>
              <th>备案主体</th>
              <th>扫描时间</th>
            </tr>
          </thead>
          <tbody>
            {loading && <tr><td colSpan={7} className="text-muted">加载中...</td></tr>}
            {!loading && items.length === 0 && <tr><td colSpan={7} className="text-muted">暂无数据</td></tr>}
            {items.map((v, i) => (
              <tr key={i}>
                <td className="fw-500">{v.vuln_name || '-'}</td>
                <td><span className={`badge ${severityBadgeClass(v.severity)}`}>{v.severity || '-'}</span></td>
                <td className="fw-mono" title={v.asset ?? ''}>{(v.asset || '').length > 60 ? (v.asset || '').slice(0, 60) + '...' : (v.asset || '-')}</td>
                <td>{v.icp_domain || '-'}</td>
                <td>{v.icp_number || '-'}</td>
                <td>{v.icp_company || '-'}</td>
                <td>{formatDateTime(v.scanned_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Pagination total={total} limit={PAGE_SIZE} offset={offset} onChange={setOffset} />
    </div>
  );
}
