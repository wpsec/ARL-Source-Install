import {
  lazy,
  Suspense,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Lock, Menu, X } from 'lucide-react';
import { BrowserRouter, useLocation, useNavigate } from 'react-router-dom';
import {
  ACTIVE_MODULE_KEY,
  ACTIVE_MODULE_FILTERS_KEY,
  TOKEN_KEY,
  USERNAME_KEY,
  buildFilterSignature,
  formatPartialTaskSubmission,
  requestApi,
} from './api/client';
import Sidebar from './components/Sidebar';
import { Modal } from './components/ui/Modal';
import { ViewErrorBoundary } from './components/ui/ErrorBoundary';
import SystemMonitorMiniWidget from './components/SystemMonitorMiniWidget';
import { TASK_DETAIL_TABS, getModuleById, resolveStoredModuleId } from './config/modules';
import { ThemeProvider } from './context/ThemeContext';
import { applyPathTemplate, deepClone } from './domain/format';
import type {JsonValue, ModuleAction, OpenModuleHandler} from './domain/types';
import { buildModuleUrl, resolveModuleRoute } from './routing/routes';
import { LoginView } from './views/LoginView';
import {
  CONSOLE_ALERT_ERROR_CLASS,
  CONSOLE_ICON_BUTTON_CLASS,
  CONSOLE_INPUT_CLASS,
  CONSOLE_PRIMARY_BUTTON_CLASS,
} from './ui/classes';

// 路由级代码分割（docs/04 Phase 4）：视图按需加载，首屏 bundle 不再包含全部页面。
const DashboardView = lazy(() => import('./views/DashboardView').then((m) => ({ default: m.DashboardView })));
const SystemMonitorView = lazy(() => import('./views/SystemMonitorView').then((m) => ({ default: m.SystemMonitorView })));
const ApiConsoleView = lazy(() => import('./views/ApiConsoleView').then((m) => ({ default: m.ApiConsoleView })));
const ConfigConsoleView = lazy(() => import('./views/ConfigConsoleView').then((m) => ({ default: m.ConfigConsoleView })));
const ConfigAiManagementPanel = lazy(() => import('./views/AiConsoleView').then((m) => ({ default: m.ConfigAiManagementPanel })));
const DingtalkIntegrationView = lazy(() => import('./views/DingtalkIntegrationView').then((m) => ({ default: m.DingtalkIntegrationView })));
const IcpQueryView = lazy(() => import('./views/IcpQueryView').then((m) => ({ default: m.IcpQueryView })));
const TableModuleView = lazy(() => import('./views/TableModuleView').then((m) => ({ default: m.TableModuleView })));
const ActionDialog = lazy(() => import('./views/ActionDialog').then((m) => ({ default: m.ActionDialog })));

function ViewFallback() {
  return (
    <div className="flex min-h-64 items-center justify-center gap-3 text-sm text-content-muted">
      <span className="loading loading-spinner loading-sm" aria-label="加载中" />
      页面加载中…
    </div>
  );
}

function readStoredModuleFilters(): Record<string, JsonValue> {
  try {
    const raw = localStorage.getItem(ACTIVE_MODULE_FILTERS_KEY);
    if (!raw) return {};
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};

    return Object.entries(parsed).reduce<Record<string, JsonValue>>((result, [moduleId, filters]) => {
      if (!moduleId || !filters || typeof filters !== 'object' || Array.isArray(filters)) return result;
      result[moduleId] = filters as JsonValue;
      return result;
    }, {});
  } catch {
    return {};
  }
}

export function MainShell() {
  const queryClient = useQueryClient();
  const location = useLocation();
  const navigate = useNavigate();
  // 全局动作（侧边栏"新建扫描"等）成功后的列表失效信号：TableModuleView 激活 effect 依赖它重跑，
  // 否则"已在任务页时新建任务"没有可见刷新路径（openModule 同模块不重挂载）。
  const [listRefreshSignal, setListRefreshSignal] = useState(0);
  const [token, setToken] = useState(() => localStorage.getItem(TOKEN_KEY) || '');
  const [username, setUsername] = useState(() => localStorage.getItem(USERNAME_KEY) || 'admin');
  const [activeModuleId, setActiveModuleId] = useState(() => (
    resolveModuleRoute(window.location.pathname, window.location.search)?.moduleId
    || resolveStoredModuleId(localStorage.getItem(ACTIVE_MODULE_KEY))
  ));
  const [moduleExternalFilters, setModuleExternalFilters] = useState<Record<string, JsonValue>>(() => {
    const route = resolveModuleRoute(window.location.pathname, window.location.search);
    if (!route) return readStoredModuleFilters();
    return Object.keys(route.filters).length > 0 ? { [route.moduleId]: route.filters } : {};
  });
  const [moduleScrollResetTokens, setModuleScrollResetTokens] = useState<Record<string, number>>({});
  const [globalAction, setGlobalAction] = useState<ModuleAction | null>(null);
  const [globalActionPayload, setGlobalActionPayload] = useState<JsonValue>({});
  const [globalNotice, setGlobalNotice] = useState<{ text: string; partial?: boolean } | null>(null);
  const [loginError, setLoginError] = useState('');
  const [loginLoading, setLoginLoading] = useState(false);
  const [passwdDialogOpen, setPasswdDialogOpen] = useState(false);
  const [passwdForm, setPasswdForm] = useState({ old_password: '', new_password: '', check_password: '' });
  const [passwdError, setPasswdError] = useState('');
  const [passwdLoading, setPasswdLoading] = useState(false);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const mainScrollRef = useRef<HTMLElement | null>(null);
  const moduleScrollResetCounterRef = useRef(0);

  const activeModule = getModuleById(activeModuleId);

  useEffect(() => {
    if (location.pathname === '/') {
      const storedModuleId = resolveStoredModuleId(localStorage.getItem(ACTIVE_MODULE_KEY));
      const storedFilters = readStoredModuleFilters()[storedModuleId] || {};
      navigate(buildModuleUrl(storedModuleId, storedFilters), { replace: true });
      return;
    }

    const route = resolveModuleRoute(location.pathname, location.search);
    if (!route) {
      navigate('/dashboard', { replace: true });
      return;
    }

    setActiveModuleId((current) => current === route.moduleId ? current : route.moduleId);
    setModuleExternalFilters((current) => {
      const currentFilters = current[route.moduleId] || {};
      if (buildFilterSignature(currentFilters) === buildFilterSignature(route.filters)) return current;
      const next = { ...current };
      if (Object.keys(route.filters).length > 0) next[route.moduleId] = route.filters;
      else delete next[route.moduleId];
      return next;
    });
  }, [location.key, location.pathname, location.search, navigate]);
  const viewToModuleMap: Record<string, string> = {
    dashboard: 'dashboard',
    tasks: 'task',
    assets: 'site',
    icp_query: 'icp_query',
    asset_monitor: 'scheduler',
    groups: 'asset_scope',
    monitoring: 'system_monitor',
    policies: 'policy',
    fingerprints: 'fingerprint',
    pocs: 'poc',
    schedules: 'task_schedule',
    github_mgmt: 'github_task',
    github_monitor: 'github_scheduler',
    api_mgmt: 'api_console',
    config_mgmt: 'config_console',
    ai_mgmt: 'ai_console',
    dingtalk: 'dingtalk_api',
  };
  const moduleToViewMap = useMemo(() => {
    const reversed: Record<string, string> = {};
    Object.entries(viewToModuleMap).forEach(([view, moduleId]) => {
      reversed[moduleId] = view;
    });
    reversed.asset_site = 'groups';
    reversed.asset_domain = 'groups';
    reversed.asset_ip = 'groups';
    reversed.asset_wih = 'groups';
    reversed.site = 'assets';
    reversed.domain = 'assets';
    reversed.ip = 'assets';
    reversed.cert = 'assets';
    reversed.service = 'assets';
    reversed.fileleak = 'assets';
    reversed.url = 'assets';
    reversed.vuln = 'assets';
    reversed.cip = 'assets';
    reversed.npoc_service = 'assets';
    reversed.nuclei_result = 'assets';
    reversed.stat_finger = 'assets';
    reversed.wih = 'assets';
    reversed.wih_endpoint = 'assets';
    reversed.waf_host = 'assets';
    reversed.github_result = 'github_mgmt';
    reversed.github_monitor_result = 'github_monitor';
    return reversed;
  }, []);
  const openModule = useCallback<OpenModuleHandler>((moduleId, nextFilters, options) => {
    if (options?.resetScroll) {
      const targetModuleCacheKey = `${moduleId}::${buildFilterSignature(nextFilters)}`;
      moduleScrollResetCounterRef.current += 1;
      setModuleScrollResetTokens((prev) => ({
        ...prev,
        [targetModuleCacheKey]: moduleScrollResetCounterRef.current,
      }));
      if (mainScrollRef.current) {
        mainScrollRef.current.scrollTop = 0;
      }
    }
    setActiveModuleId(moduleId);
    setModuleExternalFilters((prev) => {
      const next = { ...prev };
      if (nextFilters && Object.keys(nextFilters).length > 0) {
        next[moduleId] = deepClone(nextFilters);
      } else {
        delete next[moduleId];
      }
      return next;
    });
    navigate(buildModuleUrl(moduleId, nextFilters));
  }, [navigate]);
  const activeExternalFilters = useMemo(
    () => moduleExternalFilters[activeModuleId] || {},
    [moduleExternalFilters, activeModuleId]
  );
  const activeModuleCacheKey = useMemo(
    () => `${activeModuleId}::${buildFilterSignature(activeExternalFilters)}`,
    [activeExternalFilters, activeModuleId]
  );
  const clearActiveExternalFilters = useCallback(() => {
    setModuleExternalFilters((prev) => {
      if (!prev[activeModuleId]) return prev;
      const next = { ...prev };
      delete next[activeModuleId];
      return next;
    });
    const path = buildModuleUrl(activeModuleId);
    const params = new URLSearchParams(location.search);
    Array.from(params.keys()).forEach((key) => {
      if (key.startsWith('x.')) params.delete(key);
    });
    const search = params.toString();
    navigate(search ? `${path}?${search}` : path, { replace: true });
  }, [activeModuleId, location.search, navigate]);
  const activeViewId = useMemo(() => {
    const fallbackView = moduleToViewMap[activeModuleId] || activeModuleId;
    const isTaskDetailModule = TASK_DETAIL_TABS.some((tab) => tab.id === activeModuleId);
    if (!isTaskDetailModule) return fallbackView;

    const filters = moduleExternalFilters[activeModuleId] || {};
    const taskId = String(filters.task_id || '').trim();
    if (taskId) return 'tasks';
    return fallbackView;
  }, [activeModuleId, moduleExternalFilters, moduleToViewMap]);
  const onSidebarViewChange = (viewId: string) => {
    const mappedModuleId = viewToModuleMap[viewId] || viewId;
    openModule(mappedModuleId);
  };

  const doLogin = async (name: string, pass: string) => {
    setLoginLoading(true);
    setLoginError('');
    try {
      const result = await requestApi('', '/user/login', {
        method: 'POST',
        body: {
          username: name,
          password: pass,
        },
      });

      const newToken = result?.data?.token;
      const userName = result?.data?.username || name;
      if (!newToken) {
        throw new Error('登录返回缺少 token');
      }

      localStorage.setItem(TOKEN_KEY, newToken);
      localStorage.setItem(USERNAME_KEY, userName);
      localStorage.removeItem(ACTIVE_MODULE_FILTERS_KEY);
      setToken(newToken);
      setUsername(userName);
    } catch (err: any) {
      setLoginError(err?.message || '登录失败');
    } finally {
      setLoginLoading(false);
    }
  };

  const doLogout = async () => {
    try {
      await requestApi(token, '/user/logout', { method: 'GET' });
    } catch {
      // 服务端退出失败时仍清理本地会话，避免客户端继续携带失效凭据。
      console.warn('[ARL] logout request failed; local session cleared');
    }
    localStorage.removeItem(TOKEN_KEY);
    localStorage.removeItem(USERNAME_KEY);
    localStorage.removeItem(ACTIVE_MODULE_KEY);
    localStorage.removeItem(ACTIVE_MODULE_FILTERS_KEY);
    setGlobalNotice(null);
    setToken('');
    setModuleExternalFilters({});
    setActiveModuleId('dashboard');
  };

  const changePassword = async () => {
    setPasswdLoading(true);
    setPasswdError('');
    try {
      const result = await requestApi(token, '/user/change_pass', {
        method: 'POST',
        body: passwdForm,
      });

      if (typeof result?.code === 'number' && result.code !== 200) {
        throw new Error(result?.message || '修改密码失败');
      }

      setPasswdDialogOpen(false);
      setPasswdForm({ old_password: '', new_password: '', check_password: '' });
      await doLogout();
    } catch (err: any) {
      setPasswdError(err?.message || '修改密码失败');
    } finally {
      setPasswdLoading(false);
    }
  };

  const closePasswdDialog = useCallback(() => {
    if (passwdLoading) return;
    setPasswdDialogOpen(false);
    setPasswdError('');
  }, [passwdLoading]);

  const openQuickCreateTask = () => {
    // 全局入口复用任务模块的“新建任务”动作模板
    const taskModule = getModuleById('task');
    const createTaskAction = taskModule.actions?.find((action) => action.id === 'create_task');
    if (!createTaskAction) {
      setGlobalNotice({ text: '任务模块未配置创建动作，已跳转任务管理' });
      openModule('task');
      return;
    }

    setGlobalAction(createTaskAction);
    setGlobalActionPayload(deepClone(createTaskAction.payloadTemplate || {}));
  };

  const executeGlobalAction = async (action: ModuleAction, payload: JsonValue, file?: File | null) => {
    // 与列表动作保持一致的请求封装，避免重复实现各类动作参数处理
    const resolvedPath = applyPathTemplate(action.path, payload);
    if (/\{\w+\}/.test(resolvedPath)) {
      throw new Error('存在未填写的路径参数，请补全后再执行');
    }

    let body: JsonValue | FormData | undefined;
    let query: JsonValue | undefined;
    if (action.method === 'GET') {
      if (action.sendPayloadAsQuery) query = payload;
    } else if (action.fileFieldName) {
      if (!file) throw new Error('请先选择文件');
      const formData = new FormData();
      formData.append(action.fileFieldName, file);
      Object.entries(payload || {}).forEach(([key, value]) => {
        if (value === undefined || value === null || value === '') return;
        formData.append(key, typeof value === 'string' ? value : JSON.stringify(value));
      });
      body = formData;
    } else {
      body = payload;
    }

    const result = await requestApi(token, resolvedPath, {
      method: action.method,
      body,
      query,
      download: !!action.download,
    });

    const partialSubmission = formatPartialTaskSubmission(result);
    setGlobalNotice(partialSubmission
      ? { text: partialSubmission, partial: true }
      : { text: result?.message ? `执行成功: ${result.message}` : '操作执行成功' });
    if (!action.download) {
      // 与模块内 runAction 同一套失效语义：标 stale 不后台重拉，激活视图由 signal 触发显式刷新
      queryClient.invalidateQueries({ queryKey: ['module-list', token], refetchType: 'none' });
      setListRefreshSignal((prev) => prev + 1);
    }
    if (action.id === 'create_task') {
      openModule('task');
    }
  };

  useEffect(() => {
    if (!globalNotice || globalNotice.partial) return;
    const timer = window.setTimeout(() => setGlobalNotice(null), 3200);
    return () => window.clearTimeout(timer);
  }, [globalNotice]);

  useEffect(() => {
    if (!token) return;
    localStorage.setItem(ACTIVE_MODULE_KEY, activeModuleId);
    if (Object.keys(moduleExternalFilters).length > 0) {
      localStorage.setItem(ACTIVE_MODULE_FILTERS_KEY, JSON.stringify(moduleExternalFilters));
    } else {
      localStorage.removeItem(ACTIVE_MODULE_FILTERS_KEY);
    }
  }, [token, activeModuleId, moduleExternalFilters]);

  useEffect(() => {
    if (!token) return;

    const handleEsc = (event: KeyboardEvent) => {
      if (event.key !== 'Escape') return;

      if (passwdDialogOpen) {
        event.preventDefault();
        closePasswdDialog();
        return;
      }
    };

    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, [token, passwdDialogOpen, closePasswdDialog]);

  if (!token) {
    return <LoginView onLogin={doLogin} loading={loginLoading} error={loginError} />;
  }

  return (
    <div className="arl-app relative h-screen flex bg-base-100 text-base-content overflow-hidden">
      <div className="theme-atmosphere-layer pointer-events-none absolute inset-0 z-0" aria-hidden="true" />
      <Sidebar
        activeView={activeViewId}
        onViewChange={onSidebarViewChange}
        onNewScan={() => {
          openQuickCreateTask();
          setMobileNavOpen(false);
        }}
        isOpen={mobileNavOpen}
        onClose={() => setMobileNavOpen(false)}
      />

      <main ref={mainScrollRef} className="relative z-10 min-w-0 flex-1 overflow-y-auto custom-scrollbar">
        <header className="navbar sticky top-0 z-20 min-h-16 border-b border-base-300 bg-base-200/95 px-3 backdrop-blur sm:px-4 xl:px-6">
          <button
            type="button"
            className={`${CONSOLE_ICON_BUTTON_CLASS} mr-2 shrink-0 lg:hidden`}
            aria-label="打开导航菜单"
            onClick={() => setMobileNavOpen(true)}
          >
            <Menu className="h-4 w-4" />
          </button>
          <div className="flex min-w-0 flex-1 flex-col justify-center gap-0.5">
            <nav className="breadcrumbs min-w-0 overflow-hidden p-0 text-xs sm:text-sm" aria-label="当前位置">
              <ul className="min-w-0 flex-nowrap whitespace-nowrap">
                <li><button type="button" className="text-content-muted hover:text-base-content" onClick={() => openModule('dashboard')}>ARL</button></li>
                {activeModule.id !== 'dashboard' ? <li className="text-content-muted">{activeModule.group}</li> : null}
                <li className="min-w-0 truncate font-medium text-base-content">{activeModule.label}</li>
              </ul>
            </nav>
            {globalNotice && !globalNotice.partial ? (
              <div className="truncate text-[11px] text-success sm:text-xs" role="status">{globalNotice.text}</div>
            ) : null}
          </div>
          <div className="navbar-end w-auto min-w-0 shrink-0 gap-1 sm:gap-1.5 xl:gap-2">
            <SystemMonitorMiniWidget token={token} onOpen={() => openModule('system_monitor')} />
            <span className="badge badge-ghost h-9 max-w-20 truncate border border-base-300 bg-base-100 px-2 text-xs font-medium text-base-content sm:max-w-28 xl:px-3 xl:text-sm">{username}</span>
            <button
              onClick={() => setPasswdDialogOpen(true)}
              className={CONSOLE_ICON_BUTTON_CLASS}
              title="修改密码"
            >
              <Lock className="w-4 h-4" />
            </button>
            <button
              onClick={() => void doLogout()}
              className={CONSOLE_ICON_BUTTON_CLASS}
              title="退出"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
        </header>
        {globalNotice?.partial ? (
          <div className="flex items-start gap-2 border-b border-warning/30 bg-warning/10 px-4 py-3 text-sm" role="alert">
            <p className="min-w-0 flex-1 break-words">{globalNotice.text}</p>
            <button type="button" className={CONSOLE_ICON_BUTTON_CLASS} aria-label="关闭提交提示" onClick={() => setGlobalNotice(null)}>
              <X className="h-4 w-4" />
            </button>
          </div>
        ) : null}
        <ViewErrorBoundary key={activeModuleId}>
        <Suspense fallback={<ViewFallback />}>
        {activeModule.id === 'dashboard' ? (
          <DashboardView token={token} onOpenModule={openModule} onQuickCreateTask={openQuickCreateTask} />
        ) : null}
        {activeModule.id === 'system_monitor' ? <SystemMonitorView token={token} /> : null}
        {activeModule.id === 'api_console' ? <ApiConsoleView token={token} /> : null}
        {activeModule.id === 'config_console' ? <ConfigConsoleView token={token} /> : null}
        {activeModule.id === 'ai_console' ? <ConfigAiManagementPanel token={token} /> : null}
        {activeModule.id === 'dingtalk_api' ? <DingtalkIntegrationView token={token} /> : null}
        {activeModule.id === 'icp_query' ? <IcpQueryView token={token} /> : null}
        {activeModule.id !== 'dashboard' &&
        activeModule.id !== 'system_monitor' &&
        activeModule.id !== 'api_console' &&
        activeModule.id !== 'config_console' &&
        activeModule.id !== 'ai_console' &&
        activeModule.id !== 'dingtalk_api' &&
        activeModule.id !== 'icp_query' ? (
          <TableModuleView
            module={activeModule}
            token={token}
            onOpenModule={openModule}
            externalFilters={activeExternalFilters}
            onClearExternalFilters={clearActiveExternalFilters}
            scrollResetToken={moduleScrollResetTokens[activeModuleCacheKey] || 0}
            refreshSignal={listRefreshSignal}
          />
        ) : null}
        </Suspense>
        </ViewErrorBoundary>
      </main>

      {globalAction ? (
        <Suspense fallback={null}>
        <ActionDialog
          token={token}
          action={globalAction}
          initialPayload={globalActionPayload}
          onClose={() => setGlobalAction(null)}
          onSubmit={async (payload, file) => {
            await executeGlobalAction(globalAction, payload, file);
          }}
        />
        </Suspense>
      ) : null}

      {passwdDialogOpen ? (
        <Modal open onClose={closePasswdDialog} dismissable={!passwdLoading} boxClass="w-full max-w-md!">
            <div className="flex items-center justify-between border-b border-base-300 px-6 py-4">
              <h4 className="text-lg font-semibold">修改密码</h4>
              <button
                onClick={closePasswdDialog}
                disabled={passwdLoading}
                className={CONSOLE_ICON_BUTTON_CLASS}
                aria-label="关闭弹窗"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overflow-x-hidden custom-scrollbar p-6">
              <input
                type="password"
                placeholder="旧密码"
                value={passwdForm.old_password}
                onChange={(event) => setPasswdForm((prev) => ({ ...prev, old_password: event.target.value }))}
                className={CONSOLE_INPUT_CLASS}
                disabled={passwdLoading}
              />
              <input
                type="password"
                placeholder="新密码"
                value={passwdForm.new_password}
                onChange={(event) => setPasswdForm((prev) => ({ ...prev, new_password: event.target.value }))}
                className={CONSOLE_INPUT_CLASS}
                disabled={passwdLoading}
              />
              <input
                type="password"
                placeholder="确认新密码"
                value={passwdForm.check_password}
                onChange={(event) => setPasswdForm((prev) => ({ ...prev, check_password: event.target.value }))}
                className={CONSOLE_INPUT_CLASS}
                disabled={passwdLoading}
              />

              {passwdError ? <div role="alert" className={CONSOLE_ALERT_ERROR_CLASS}>{passwdError}</div> : null}
            </div>
            <div className="shrink-0 flex flex-col gap-2 border-t border-base-300 bg-base-100 px-6 py-4 sm:flex-row sm:justify-end">
              <button
                onClick={() => void changePassword()}
                disabled={passwdLoading}
                className={`${CONSOLE_PRIMARY_BUTTON_CLASS} w-full sm:w-auto`}
              >
                {passwdLoading ? '提交中...' : '提交并重新登录'}
              </button>
            </div>
        </Modal>
      ) : null}
    </div>
  );
}

export default function App() {
  return (
    <BrowserRouter>
      <ThemeProvider>
        <MainShell />
      </ThemeProvider>
    </BrowserRouter>
  );
}
