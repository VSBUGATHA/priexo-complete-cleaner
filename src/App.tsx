import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { MotionConfig } from "motion/react";
import {
  cleanItems,
  cleanUninstallLeftovers,
  clearWindowsClipboard,
  DEFAULT_SETTINGS,
  fixSoftwareHealth,
  getMemoryStatus,
  getSettings,
  getSystemInfo,
  inspectDiskMaxState,
  openUninstallLocation,
  openVirtualMemorySettings,
  quitApp,
  relaunchAdmin,
  restartWindowsExplorer,
  runDiskMaxProcess,
  runMemoryCleanSequence,
  saveDiskMaxSettings,
  scanCDrive,
  scanInstalledPrograms,
  scanSoftwareHealth,
  scanWindowsApps,
  skipDiskMaxStep,
  stopDiskMaxProcess,
  subscribeDiskMaxProgress,
  subscribeMemCleanProgress,
  subscribeUninstallProgress,
  trimSingleProcessMemory,
  uninstallPrograms,
  uninstallWindowsApps,
  updateSettings,
} from "./lib/api";
import { buildDiskMaxPreset, buildFullAutoDiskMaxSettings } from "./lib/diskmaxPresets";
import { formatBytes } from "./lib/format";
import {
  applyPresetSelection,
  buildCleanRequest,
  buildDefaultSelection,
  computeSelectionTotals,
  filterCategories,
  toggleCategorySelection,
  type SelectionMap,
  type WholeCategoryMap,
} from "./lib/selection";
import { useUiStore } from "./lib/ui";
import { showMainWindow } from "./lib/win";
import type {
  AppSettings,
  CDriveScanResult,
  CleanCategory,
  CleanExecutionResult,
  DiskMaxEnvironmentState,
  DiskMaxExecutionResult,
  DiskMaxPreset,
  DiskMaxProgressEvent,
  DiskMaxSettings,
  LeftoverItem,
  MemoryCleanExecutionResult,
  MemoryCleanProgressEvent,
  MemorySnapshot,
  ProgramScanResult,
  SoftwareHealthFixResult,
  SoftwareHealthIssue,
  SoftwareHealthScanResult,
  SystemSummary,
  UninstallBatchRequest,
  UninstallExecutionResult,
  UninstallProgressEvent,
  WindowsAppScanResult,
} from "./types";
import { Icon } from "./design/icons";
import { MenuHost } from "./components/MenuHost";
import { ToastHost } from "./components/ToastHost";
import { TooltipHost } from "./components/TooltipHost";
import { CleanerGridView } from "./views/CleanerGridView";
import { ConfirmCleanModal } from "./views/ConfirmCleanModal";
import {
  DiskCleanerOptimizerView,
  type DiskMaxLogEntry,
} from "./views/DiskCleanerOptimizerView";
import {
  MemoryCleanerView,
  type MemorySessionStats,
} from "./views/MemoryCleanerView";
import { SettingsSheet } from "./views/SettingsSheet";
import { Sidebar } from "./views/Sidebar";
import { StatusBar } from "./views/StatusBar";
import { Toolbar } from "./views/Toolbar";
import { UninstallView } from "./views/UninstallView";

function resolveEffectiveTheme(mode: AppSettings["appearance"]["theme"]): "dark" | "light" {
  if (mode === "light" || mode === "dark") return mode;
  return window.matchMedia?.("(prefers-color-scheme: light)").matches ? "light" : "dark";
}

export function App() {
  const [settings, setSettings] = useState<AppSettings>(DEFAULT_SETTINGS);
  const [systemInfo, setSystemInfo] = useState<SystemSummary | null>(null);
  const [scanResult, setScanResult] = useState<CDriveScanResult | null>(null);
  const [scanning, setScanning] = useState(false);
  const [cleaning, setCleaning] = useState(false);
  const [itemSelection, setItemSelection] = useState<SelectionMap>({});
  const [wholeCategory, setWholeCategory] = useState<WholeCategoryMap>({});
  const [vmTargetDrive, setVmTargetDrive] = useState<string | null>(null);
  const [lastCleanResult, setLastCleanResult] = useState<CleanExecutionResult | null>(null);
  const [bannerDismissed, setBannerDismissed] = useState(false);

  const [diskMaxState, setDiskMaxState] = useState<DiskMaxEnvironmentState | null>(null);
  const [diskMaxSettings, setDiskMaxSettings] = useState<DiskMaxSettings>(() =>
    buildFullAutoDiskMaxSettings([])
  );
  const [diskMaxAnalyzing, setDiskMaxAnalyzing] = useState(false);
  const [diskMaxRunning, setDiskMaxRunning] = useState(false);
  const [diskMaxProgress, setDiskMaxProgress] = useState<DiskMaxProgressEvent | null>(null);
  const [diskMaxLogs, setDiskMaxLogs] = useState<DiskMaxLogEntry[]>([]);
  const [diskMaxResult, setDiskMaxResult] = useState<DiskMaxExecutionResult | null>(null);

  const [memorySnapshot, setMemorySnapshot] = useState<MemorySnapshot | null>(null);
  const [memoryStats, setMemoryStats] = useState<MemorySessionStats | null>(null);
  const [memCleanRunning, setMemCleanRunning] = useState(false);
  const [memCleanProgress, setMemCleanProgress] = useState<MemoryCleanProgressEvent | null>(null);
  const [memCleanResult, setMemCleanResult] = useState<MemoryCleanExecutionResult | null>(null);

  const [programScan, setProgramScan] = useState<ProgramScanResult | null>(null);
  const [windowsAppsScan, setWindowsAppsScan] = useState<WindowsAppScanResult | null>(null);
  const [healthScan, setHealthScan] = useState<SoftwareHealthScanResult | null>(null);
  const [scanningPrograms, setScanningPrograms] = useState(false);
  const [scanningWinApps, setScanningWinApps] = useState(false);
  const [scanningHealth, setScanningHealth] = useState(false);
  const [executingUninstall, setExecutingUninstall] = useState(false);
  const [fixingHealth, setFixingHealth] = useState(false);
  const [uninstallProgress, setUninstallProgress] = useState<UninstallProgressEvent | null>(null);
  const [lastUninstallResult, setLastUninstallResult] = useState<UninstallExecutionResult | null>(
    null
  );
  const [lastHealthFixResult, setLastHealthFixResult] = useState<SoftwareHealthFixResult | null>(
    null
  );
  const [pendingLeftovers, setPendingLeftovers] = useState<LeftoverItem[]>([]);

  const diskMaxRunningRef = useRef(false);
  const diskMaxAutoStartedRef = useRef(false);
  const memCleanRunningRef = useRef(false);
  const uninstallInitRef = useRef(false);
  const memStatsAccRef = useRef<{
    count: number;
    sumBytes: number;
    sumPct: number;
    minBytes: number;
    maxBytes: number;
    minPct: number;
    maxPct: number;
  } | null>(null);
  const logSeqRef = useRef(0);

  const activeView = useUiStore((s) => s.activeView);
  const setActiveView = useUiStore((s) => s.setActiveView);
  const uninstallTab = useUiStore((s) => s.uninstallTab);
  const setDiskMaxStep = useUiStore((s) => s.setDiskMaxStep);
  const nav = useUiStore((s) => s.nav);
  const seg = useUiStore((s) => s.seg);
  const search = useUiStore((s) => s.search);
  const confirmOpen = useUiStore((s) => s.confirmOpen);
  const setConfirmOpen = useUiStore((s) => s.setConfirmOpen);
  const openSettings = useUiStore((s) => s.openSettings);
  const pushToast = useUiStore((s) => s.pushToast);

  const runDiskMaxAnalyze = useCallback(async () => {
    setDiskMaxAnalyzing(true);
    try {
      const state = await inspectDiskMaxState();
      setDiskMaxState(state);
      setDiskMaxSettings(state.settings);
      return state;
    } catch (err) {
      pushToast({
        tone: "error",
        title: "DiskMax Preflight Failed",
        body: String(err),
      });
      return null;
    } finally {
      setDiskMaxAnalyzing(false);
    }
  }, [pushToast]);

  const handleRunDiskMax = useCallback(
    async (overrideSettings?: DiskMaxSettings) => {
      if (diskMaxRunningRef.current) return;
      diskMaxRunningRef.current = true;
      setDiskMaxRunning(true);
      setDiskMaxResult(null);
      setDiskMaxLogs([]);
      setDiskMaxProgress({
        phase: "user",
        phaseTitle: "Processing your user account...",
        phaseIcon: "user",
        stepLabel: "Starting DiskMax automatic sweep across all features...",
        statusTag: "System+ Scan",
        logLine: null,
        detailPath: null,
        phasePercent: 2,
        percent: 2,
        freedBytes: 0,
      });
      try {
        const res = await runDiskMaxProcess(overrideSettings ?? diskMaxSettings);
        setDiskMaxResult(res);
        pushToast({
          tone: "success",
          title: `DiskMax Freed ${formatBytes(res.freedBytes)}`,
          body:
            res.optimizedDrives.length > 0
              ? `Optimized drives ${res.optimizedDrives.join(", ")} · ${res.databasesCompacted} DB(s) compacted`
              : `${res.actionsCompleted} actions completed in ${(res.durationMs / 1000).toFixed(1)}s`,
        });
        void runDiskMaxAnalyze();
      } catch (err) {
        pushToast({
          tone: "error",
          title: "Disk Cleaner & Optimizer Failed",
          body: String(err),
        });
      } finally {
        diskMaxRunningRef.current = false;
        setDiskMaxRunning(false);
      }
    },
    [diskMaxSettings, pushToast, runDiskMaxAnalyze]
  );

  const handleSelectDiskCleanup = useCallback(() => {
    setActiveView("disk_cleanup");
  }, [setActiveView]);

  const handleSelectDiskOptimizer = useCallback(() => {
    setActiveView("disk_optimizer");
    if (diskMaxRunningRef.current) return;
    if (!diskMaxAutoStartedRef.current) {
      diskMaxAutoStartedRef.current = true;
      void (async () => {
        const st = await runDiskMaxAnalyze();
        if (!diskMaxRunningRef.current) {
          await handleRunDiskMax(st?.settings);
        }
      })();
    }
  }, [handleRunDiskMax, runDiskMaxAnalyze, setActiveView]);

  const handleUpdateDiskMaxSettings = useCallback(
    (next: DiskMaxSettings) => {
      setDiskMaxSettings(next);
      void saveDiskMaxSettings(next).catch((err) =>
        pushToast({
          tone: "error",
          title: "Could not save DiskMax profile",
          body: String(err),
        })
      );
    },
    [pushToast]
  );

  const handleApplyDiskMaxPreset = useCallback(
    (preset: Exclude<DiskMaxPreset, "custom">) => {
      const next = buildDiskMaxPreset(
        preset,
        diskMaxState?.drives ?? systemInfo?.drives ?? []
      );
      handleUpdateDiskMaxSettings(next);
    },
    [diskMaxState?.drives, handleUpdateDiskMaxSettings, systemInfo?.drives]
  );

  const handleResetDiskMax = useCallback(() => {
    const next = buildFullAutoDiskMaxSettings(
      diskMaxState?.drives ?? systemInfo?.drives ?? []
    );
    handleUpdateDiskMaxSettings(next);
    setDiskMaxStep(0);
    pushToast({
      tone: "info",
      title: "DiskMax Preferences Reset",
      body: "Restored full automatic cleanup & optimization defaults.",
    });
  }, [
    diskMaxState?.drives,
    handleUpdateDiskMaxSettings,
    pushToast,
    setDiskMaxStep,
    systemInfo?.drives,
  ]);

  const handleSkipDiskMax = useCallback(() => {
    void skipDiskMaxStep();
  }, []);

  const handleStopDiskMax = useCallback(() => {
    void stopDiskMaxProcess();
  }, []);

  const updateMemStats = useCallback((snap: MemorySnapshot) => {
    const cur = snap.usedPhysBytes;
    const pct = snap.memoryLoadPct;
    const prev = memStatsAccRef.current;
    const next = prev
      ? {
          count: prev.count + 1,
          sumBytes: prev.sumBytes + cur,
          sumPct: prev.sumPct + pct,
          minBytes: Math.min(prev.minBytes, cur),
          maxBytes: Math.max(prev.maxBytes, cur),
          minPct: Math.min(prev.minPct, pct),
          maxPct: Math.max(prev.maxPct, pct),
        }
      : {
          count: 1,
          sumBytes: cur,
          sumPct: pct,
          minBytes: cur,
          maxBytes: cur,
          minPct: pct,
          maxPct: pct,
        };
    memStatsAccRef.current = next;
    setMemoryStats({
      avgBytes: next.sumBytes / next.count,
      avgPct: next.sumPct / next.count,
      minBytes: next.minBytes,
      maxBytes: next.maxBytes,
      minPct: next.minPct,
      maxPct: next.maxPct,
    });
  }, []);

  const refreshMemorySnapshot = useCallback(
    async (includeProcesses = true) => {
      try {
        const snap = await getMemoryStatus(includeProcesses);
        setMemorySnapshot(snap);
        updateMemStats(snap);
        return snap;
      } catch {
        return null;
      }
    },
    [updateMemStats]
  );

  const handleRunMemorySequence = useCallback(
    async (runTrim: boolean, runCache: boolean, runKingshiper = true) => {
      if (memCleanRunningRef.current) return;
      memCleanRunningRef.current = true;
      setMemCleanRunning(true);
      setMemCleanResult(null);
      setMemCleanProgress({
        activeStep: runTrim
          ? "trim_working_set"
          : runCache
            ? "clear_system_cache"
            : "kingshiper_memory_clean",
        trimStatus: runTrim ? "running" : "skipped",
        cacheStatus: runCache ? (runTrim ? "pending" : "running") : "skipped",
        kingshiperStatus: runKingshiper
          ? runTrim || runCache
            ? "pending"
            : "running"
          : "skipped",
        statusText: runTrim
          ? "Step 1/3: Trimming Processes' Working Set..."
          : runCache
            ? "Step 2/3: Clearing System Cache..."
            : "Step 3/3: Kernel Memory Clean...",
        detailText: "Initializing Windows memory cleanup pipeline...",
        percent: 5,
        processesTrimmed: 0,
        totalProcesses: memorySnapshot?.processCount ?? 0,
        trimReclaimedBytes: 0,
        cacheReclaimedBytes: 0,
        kingshiperReclaimedBytes: 0,
        currentUsedBytes: memorySnapshot?.usedPhysBytes ?? 0,
        totalPhysBytes: memorySnapshot?.totalPhysBytes ?? 0,
        memoryLoadPct: memorySnapshot?.memoryLoadPct ?? 0,
      });

      try {
        const res = await runMemoryCleanSequence(runTrim, runCache, runKingshiper);
        setMemCleanResult(res);
        setMemorySnapshot(res.snapshot);
        updateMemStats(res.snapshot);
        pushToast({
          tone: "success",
          title: `Memory Reclaimed ${formatBytes(res.reclaimedBytes)}`,
          body: `${res.processesTrimmed} process(es) trimmed · RAM load ${res.snapshot.memoryLoadPct}%`,
        });
      } catch (err) {
        pushToast({
          tone: "error",
          title: "Memory Cleaner Failed",
          body: String(err),
        });
      } finally {
        memCleanRunningRef.current = false;
        setMemCleanRunning(false);
      }
    },
    [memorySnapshot, pushToast, updateMemStats]
  );

  const handleSelectMemoryCleaner = useCallback(() => {
    setActiveView("memory_cleaner");
    void refreshMemorySnapshot(true);
    if (!memCleanRunningRef.current) {
      void handleRunMemorySequence(true, true, true);
    }
  }, [handleRunMemorySequence, refreshMemorySnapshot, setActiveView]);

  const runProgramScan = useCallback(async () => {
    setScanningPrograms(true);
    try {
      const res = await scanInstalledPrograms();
      setProgramScan(res);
      return res;
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Programs Scan Failed",
        body: String(err),
      });
      return null;
    } finally {
      setScanningPrograms(false);
    }
  }, [pushToast]);

  const runWinAppsScan = useCallback(async () => {
    setScanningWinApps(true);
    try {
      const res = await scanWindowsApps();
      setWindowsAppsScan(res);
      return res;
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Windows Apps Scan Failed",
        body: String(err),
      });
      return null;
    } finally {
      setScanningWinApps(false);
    }
  }, [pushToast]);

  const runHealthScan = useCallback(async () => {
    setScanningHealth(true);
    try {
      const res = await scanSoftwareHealth();
      setHealthScan(res);
      return res;
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Software Health Scan Failed",
        body: String(err),
      });
      return null;
    } finally {
      setScanningHealth(false);
    }
  }, [pushToast]);

  const handleSelectUninstall = useCallback(() => {
    setActiveView("uninstall");
    if (!uninstallInitRef.current) {
      uninstallInitRef.current = true;
      void Promise.all([runProgramScan(), runWinAppsScan(), runHealthScan()]);
    }
  }, [runHealthScan, runProgramScan, runWinAppsScan, setActiveView]);

  const handleUninstallPrograms = useCallback(
    async (req: UninstallBatchRequest) => {
      setExecutingUninstall(true);
      setLastUninstallResult(null);
      setUninstallProgress({
        phase: "prepare",
        title: "Preparing program uninstallation...",
        detail: `Validating ${req.ids.length} selected program(s)...`,
        currentItem: null,
        completedItems: 0,
        totalItems: req.ids.length,
        percent: 4,
        freedBytes: 0,
        leftoversFound: 0,
      });
      try {
        const res = await uninstallPrograms(req);
        setLastUninstallResult(res);
        setPendingLeftovers(res.pendingLeftovers);
        pushToast({
          tone: res.failedCount > 0 && res.uninstalledCount === 0 ? "error" : "success",
          title: `Uninstalled ${res.uninstalledCount} program(s)`,
          body:
            res.pendingLeftovers.length > 0
              ? `${res.pendingLeftovers.length} residual item(s) detected by Powerful Scan — review below.`
              : `Cleaned ${res.leftoversDeleted} leftover(s) (${formatBytes(res.freedBytes)} freed).`,
        });
        await Promise.all([runProgramScan(), runHealthScan()]);
      } catch (err) {
        pushToast({
          tone: "error",
          title: "Uninstall Failed",
          body: String(err),
        });
      } finally {
        setExecutingUninstall(false);
      }
    },
    [pushToast, runHealthScan, runProgramScan]
  );

  const handleUninstallWindowsApps = useCallback(
    async (req: UninstallBatchRequest) => {
      setExecutingUninstall(true);
      setLastUninstallResult(null);
      setUninstallProgress({
        phase: "prepare",
        title: "Preparing Windows App removal...",
        detail: `Removing ${req.ids.length} selected Windows App(s)...`,
        currentItem: null,
        completedItems: 0,
        totalItems: req.ids.length,
        percent: 6,
        freedBytes: 0,
        leftoversFound: 0,
      });
      try {
        const res = await uninstallWindowsApps(req);
        setLastUninstallResult(res);
        setPendingLeftovers(res.pendingLeftovers);
        pushToast({
          tone: res.failedCount > 0 && res.uninstalledCount === 0 ? "error" : "success",
          title: `Removed ${res.uninstalledCount} Windows App(s)`,
          body:
            res.pendingLeftovers.length > 0
              ? `${res.pendingLeftovers.length} AppX leftover item(s) ready to clean.`
              : `Cleaned ${res.leftoversDeleted} AppX leftover(s) (${formatBytes(res.freedBytes)} freed).`,
        });
        await Promise.all([runWinAppsScan(), runHealthScan()]);
      } catch (err) {
        pushToast({
          tone: "error",
          title: "Windows App Removal Failed",
          body: String(err),
        });
      } finally {
        setExecutingUninstall(false);
      }
    },
    [pushToast, runHealthScan, runWinAppsScan]
  );

  const handleCleanPendingLeftovers = useCallback(
    async (items: LeftoverItem[]) => {
      try {
        const res = await cleanUninstallLeftovers(items);
        setPendingLeftovers([]);
        pushToast({
          tone: res.failedCount > 0 && res.deletedCount === 0 ? "error" : "success",
          title: `Cleaned ${res.deletedCount} leftover(s)`,
          body: `${formatBytes(res.freedBytes)} reclaimed${res.requiresReboot ? " · Reboot scheduled for locked files" : "."}`,
        });
        await runHealthScan();
        return res;
      } catch (err) {
        pushToast({
          tone: "error",
          title: "Leftover Cleanup Failed",
          body: String(err),
        });
        return null;
      }
    },
    [pushToast, runHealthScan]
  );

  const handleFixSoftwareHealth = useCallback(
    async (issues: SoftwareHealthIssue[]) => {
      if (issues.length === 0) return;
      setFixingHealth(true);
      setLastHealthFixResult(null);
      setUninstallProgress({
        phase: "health_fix",
        title: "Cleaning Laptop Software Health...",
        detail: `Fixing ${issues.length} selected issue(s)...`,
        currentItem: null,
        completedItems: 0,
        totalItems: issues.length,
        percent: 5,
        freedBytes: 0,
        leftoversFound: issues.length,
      });
      try {
        const res = await fixSoftwareHealth(issues);
        setLastHealthFixResult(res);
        pushToast({
          tone: res.failedCount > 0 && res.fixedCount === 0 ? "error" : "success",
          title: `Fixed ${res.fixedCount} Software Health issue(s)`,
          body: `${formatBytes(res.freedBytes)} freed${res.requiresReboot ? ` · ${res.rebootScheduledCount} locked item(s) scheduled for reboot` : "."}`,
        });
        await Promise.all([runHealthScan(), runProgramScan()]);
      } catch (err) {
        pushToast({
          tone: "error",
          title: "Software Health Cleanup Failed",
          body: String(err),
        });
      } finally {
        setFixingHealth(false);
      }
    },
    [pushToast, runHealthScan, runProgramScan]
  );

  const handleOpenUninstallLocation = useCallback(
    async (path: string) => {
      try {
        await openUninstallLocation(path);
      } catch (err) {
        pushToast({
          tone: "error",
          title: "Could Not Open Folder",
          body: String(err),
        });
      }
    },
    [pushToast]
  );

  const handleTrimSingleProcess = useCallback(
    async (pid: number, name: string) => {
      try {
        const saved = await trimSingleProcessMemory(pid);
        pushToast({
          tone: "success",
          title: `Trimmed ${name}`,
          body: `Reclaimed ${formatBytes(saved)} from PID ${pid}.`,
        });
        await refreshMemorySnapshot(true);
      } catch (err) {
        pushToast({
          tone: "error",
          title: `Failed trimming ${name}`,
          body: String(err),
        });
      }
    },
    [pushToast, refreshMemorySnapshot]
  );

  const handleClearClipboard = useCallback(async () => {
    try {
      await clearWindowsClipboard();
      pushToast({
        tone: "info",
        title: "Clipboard Cleared",
        body: "Emptied Windows system clipboard contents.",
      });
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Clipboard Clear Failed",
        body: String(err),
      });
    }
  }, [pushToast]);

  const handleRestartExplorer = useCallback(async () => {
    try {
      await restartWindowsExplorer();
      pushToast({
        tone: "info",
        title: "Windows Explorer Restarted",
        body: "explorer.exe was cleanly restarted.",
      });
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Explorer Restart Failed",
        body: String(err),
      });
    }
  }, [pushToast]);

  useEffect(() => {
    void refreshMemorySnapshot(false);
  }, [refreshMemorySnapshot]);

  useEffect(() => {
    if (activeView !== "memory_cleaner") return;
    const timer = window.setInterval(() => {
      if (!memCleanRunningRef.current) {
        void refreshMemorySnapshot(false);
      }
    }, 2000);
    return () => window.clearInterval(timer);
  }, [activeView, refreshMemorySnapshot]);

  useEffect(() => {
    let unsub = () => {};
    void subscribeMemCleanProgress((ev) => {
      setMemCleanProgress(ev);
    }).then((fn) => {
      unsub = fn;
    });
    return () => unsub();
  }, []);

  useEffect(() => {
    let unsub = () => {};
    void subscribeUninstallProgress((ev) => {
      setUninstallProgress(ev);
    }).then((fn) => {
      unsub = fn;
    });
    return () => unsub();
  }, []);

  useEffect(() => {
    let unsub = () => {};
    void subscribeDiskMaxProgress((ev) => {
      setDiskMaxProgress(ev);
      if (ev.logLine) {
        const line = ev.logLine;
        const ph = ev.phaseTitle;
        setDiskMaxLogs((prev) => {
          const last = prev[prev.length - 1];
          if (last && last.text === line && last.phase === ph) return prev;
          return [...prev.slice(-140), { id: ++logSeqRef.current, phase: ph, text: line }];
        });
      }
    }).then((fn) => {
      unsub = fn;
    });
    return () => unsub();
  }, []);

  const runScan = useCallback(async () => {
    setScanning(true);
    try {
      const result = await scanCDrive();
      setScanResult(result);
      const defaults = buildDefaultSelection(result.categories);
      setItemSelection(defaults.itemSelection);
      setWholeCategory(defaults.wholeCategory);
      setVmTargetDrive(result.virtualMemory.targetDrive);
    } catch (err) {
      pushToast({
        tone: "error",
        title: "C: Drive Scan Failed",
        body: String(err),
      });
    } finally {
      setScanning(false);
    }
  }, [pushToast]);

  useEffect(() => {
    let active = true;
    const init = async () => {
      try {
        const [loadedSettings, sys] = await Promise.all([getSettings(), getSystemInfo()]);
        if (!active) return;
        setSettings(loadedSettings);
        setSystemInfo(sys);
      } finally {
        await showMainWindow();
      }
      if (active) {
        await runScan();
      }
    };
    void init();
    return () => {
      active = false;
    };
  }, [runScan]);

  useEffect(() => {
    const applyTheme = () => {
      const root = document.documentElement;
      const effTheme = resolveEffectiveTheme(settings.appearance.theme);
      root.dataset.os = "windows";
      root.dataset.window = "main";
      root.dataset.theme = effTheme;
      root.dataset.accent = settings.appearance.accent;
      root.dataset.density = settings.appearance.density;
      root.classList.toggle("no-blur", settings.appearance.reduceTransparency);
      root.classList.toggle("reduce-motion", settings.appearance.motion === "reduced");
      root.classList.toggle(
        "window-material",
        Boolean(systemInfo?.nativeMaterial && settings.appearance.windowMaterial)
      );
    };
    applyTheme();
    const mq = window.matchMedia?.("(prefers-color-scheme: light)");
    const listener = () => {
      if (settings.appearance.theme === "system") applyTheme();
    };
    mq?.addEventListener("change", listener);
    return () => mq?.removeEventListener("change", listener);
  }, [settings, systemInfo]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "r") || e.key === "F5") {
        e.preventDefault();
        if (activeView === "disk_optimizer") {
          if (!diskMaxAnalyzing && !diskMaxRunning) void runDiskMaxAnalyze();
        } else if (activeView === "memory_cleaner") {
          if (!memCleanRunning) void refreshMemorySnapshot(true);
        } else if (activeView === "uninstall") {
          if (!scanningPrograms && !scanningWinApps && !scanningHealth && !executingUninstall && !fixingHealth) {
            if (uninstallTab === "software_health") void runHealthScan();
            else if (uninstallTab === "windows_apps") void runWinAppsScan();
            else void runProgramScan();
          }
        } else if (!scanning && !cleaning) {
          void runScan();
        }
      } else if ((e.ctrlKey || e.metaKey) && e.key === ",") {
        e.preventDefault();
        openSettings("appearance");
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    activeView,
    cleaning,
    diskMaxAnalyzing,
    diskMaxRunning,
    executingUninstall,
    fixingHealth,
    memCleanRunning,
    openSettings,
    refreshMemorySnapshot,
    runDiskMaxAnalyze,
    runHealthScan,
    runProgramScan,
    runScan,
    runWinAppsScan,
    scanning,
    scanningHealth,
    scanningPrograms,
    scanningWinApps,
    uninstallTab,
  ]);

  const handleUpdateSettings = useCallback(
    (next: AppSettings) => {
      setSettings(next);
      void updateSettings(next).catch((err) =>
        pushToast({
          tone: "error",
          title: "Could not save settings",
          body: String(err),
        })
      );
    },
    [pushToast]
  );

  const handleRelaunchAdmin = useCallback(async () => {
    try {
      await relaunchAdmin();
      await quitApp();
    } catch (err) {
      pushToast({
        tone: "info",
        title: "Elevation cancelled",
        body: String(err),
      });
    }
  }, [pushToast]);

  const categories = scanResult?.categories ?? [];

  const visibleCategories = useMemo(
    () => filterCategories(categories, nav, seg, search, itemSelection, wholeCategory),
    [categories, nav, seg, search, itemSelection, wholeCategory]
  );

  const totals = useMemo(
    () => computeSelectionTotals(categories, itemSelection, wholeCategory),
    [categories, itemSelection, wholeCategory]
  );

  const handleToggleCategory = (cat: CleanCategory) => {
    const next = toggleCategorySelection(cat, itemSelection, wholeCategory);
    setItemSelection(next.itemSelection);
    setWholeCategory(next.wholeCategory);
  };

  const handleSelectPreset = (mode: "recommended" | "all" | "none") => {
    const next = applyPresetSelection(categories, mode);
    setItemSelection(next.itemSelection);
    setWholeCategory(next.wholeCategory);
  };

  const executeCleanNow = async () => {
    setConfirmOpen(false);
    const req = buildCleanRequest(categories, itemSelection, wholeCategory, vmTargetDrive);
    if (req.length === 0) return;

    setCleaning(true);
    setBannerDismissed(false);
    try {
      const res = await cleanItems(req);
      setLastCleanResult(res);
      pushToast({
        tone: res.errors.length > 0 && res.freedBytes === 0 ? "error" : "success",
        title: `Cleaned ${formatBytes(res.freedBytes)}`,
        body: res.requiresReboot
          ? "Restart Windows to finish Virtual Memory Relocation."
          : res.notes[0] ?? "C Disk Cleanup finished.",
      });
      await runScan();
    } catch (err) {
      pushToast({
        tone: "error",
        title: "Cleanup failed",
        body: String(err),
      });
    } finally {
      setCleaning(false);
    }
  };

  const handleCleanClick = () => {
    if (totals.selectedCategoryCount === 0) return;
    if (settings.confirmBeforeClean || totals.hasReviewSelected || totals.requiresReboot) {
      setConfirmOpen(true);
    } else {
      void executeCleanNow();
    }
  };

  const effectiveElevated = scanResult?.isElevated ?? systemInfo?.isElevated ?? false;
  const effectiveTheme = resolveEffectiveTheme(settings.appearance.theme);
  const uninstallBusy =
    scanningPrograms || scanningWinApps || scanningHealth || executingUninstall || fixingHealth;

  return (
    <MotionConfig
      reducedMotion={
        settings.appearance.motion === "reduced"
          ? "always"
          : settings.appearance.motion === "full"
            ? "never"
            : "user"
      }
    >
      <div
        className={[
          "win",
          "canvas",
          settings.appearance.density === "compact" ? "win--compact" : "",
          scanning || cleaning || diskMaxAnalyzing || diskMaxRunning || memCleanRunning || uninstallBusy
            ? "win--busy"
            : "",
        ]
          .filter(Boolean)
          .join(" ")}
      >
        <Sidebar
          scanResult={scanResult}
          cDrive={scanResult?.cDrive ?? systemInfo?.cDrive ?? null}
          scanning={scanning}
          isElevated={effectiveElevated}
          selectedBytes={totals.selectedBytes}
          theme={effectiveTheme}
          diskMaxState={diskMaxState}
          diskMaxAnalyzing={diskMaxAnalyzing}
          diskMaxRunning={diskMaxRunning}
          memCleanRunning={memCleanRunning}
          memoryLoadPct={memorySnapshot?.memoryLoadPct ?? null}
          uninstallBusy={uninstallBusy}
          uninstallCount={programScan?.totalCount ?? null}
          healthIssueCount={healthScan?.totalIssues ?? null}
          onSelectDiskCleanup={handleSelectDiskCleanup}
          onSelectDiskOptimizer={handleSelectDiskOptimizer}
          onSelectMemoryCleaner={handleSelectMemoryCleaner}
          onSelectUninstall={handleSelectUninstall}
          onToggleTheme={() =>
            handleUpdateSettings({
              ...settings,
              appearance: {
                ...settings.appearance,
                theme: effectiveTheme === "dark" ? "light" : "dark",
              },
            })
          }
          onRelaunchAdmin={() => void handleRelaunchAdmin()}
        />

        <main className="sheet sheet--ks">
          <Toolbar
            scanning={scanning}
            cleaning={cleaning}
            isElevated={effectiveElevated}
            selectedBytes={totals.selectedBytes}
            selectedCount={totals.selectedCategoryCount}
            diskMaxAnalyzing={diskMaxAnalyzing}
            diskMaxRunning={diskMaxRunning}
            memCleanRunning={memCleanRunning}
            uninstallBusy={uninstallBusy}
            onScan={() => void runScan()}
            onClean={handleCleanClick}
            onSelectPreset={handleSelectPreset}
            onAnalyzeDiskMax={() => void runDiskMaxAnalyze()}
            onRunDiskMax={() => void handleRunDiskMax()}
            onResetDiskMax={handleResetDiskMax}
            onRefreshMemory={() => void refreshMemorySnapshot(true)}
            onCleanMemory={() => void handleRunMemorySequence(true, true, true)}
            onRefreshUninstall={() => {
              if (uninstallTab === "windows_apps") void runWinAppsScan();
              else void runProgramScan();
            }}
            onScanSoftwareHealth={() => void runHealthScan()}
            onRelaunchAdmin={() => void handleRelaunchAdmin()}
          />

          {activeView === "disk_cleanup" ? (
            <>
              <div className="banner-stack">
                {lastCleanResult && !bannerDismissed ? (
                  <div
                    className={
                      lastCleanResult.requiresReboot || lastCleanResult.errors.length > 0
                        ? "banner banner--warn"
                        : "banner banner--ok"
                    }
                    style={{ margin: "10px 24px 0" }}
                  >
                    <Icon
                      name={
                        lastCleanResult.requiresReboot || lastCleanResult.errors.length > 0
                          ? "warning"
                          : "finished"
                      }
                      size={17}
                    />
                    <div className="ellipsis">
                      <b>Cleaned {formatBytes(lastCleanResult.freedBytes)}</b> in{" "}
                      {lastCleanResult.durationMs} ms.{" "}
                      {lastCleanResult.requiresReboot
                        ? "Restart Windows to finalize Virtual Memory Relocation."
                        : lastCleanResult.notes[0] ?? lastCleanResult.errors[0] ?? ""}
                    </div>
                    <button
                      type="button"
                      className="tb-btn"
                      style={{ width: 26, height: 26 }}
                      aria-label="Dismiss summary banner"
                      onClick={() => setBannerDismissed(true)}
                    >
                      <Icon name="close" size={14} />
                    </button>
                  </div>
                ) : null}
              </div>

              <CleanerGridView
                categories={visibleCategories}
                allCategories={categories}
                scanResult={scanResult}
                cDrive={scanResult?.cDrive ?? systemInfo?.cDrive ?? null}
                scanning={scanning}
                cleaning={cleaning}
                selectedBytes={totals.selectedBytes}
                selectedCount={totals.selectedCategoryCount}
                itemSelection={itemSelection}
                wholeCategory={wholeCategory}
                onScan={() => void runScan()}
                onClean={handleCleanClick}
                onToggleCategory={handleToggleCategory}
              />
            </>
          ) : activeView === "disk_optimizer" ? (
            <DiskCleanerOptimizerView
              envState={diskMaxState}
              settings={diskMaxSettings}
              analyzing={diskMaxAnalyzing}
              running={diskMaxRunning}
              progress={diskMaxProgress}
              logs={diskMaxLogs}
              result={diskMaxResult}
              onUpdateSettings={handleUpdateDiskMaxSettings}
              onApplyPreset={handleApplyDiskMaxPreset}
              onRunProcess={() => void handleRunDiskMax()}
              onSkipStep={handleSkipDiskMax}
              onStopProcess={handleStopDiskMax}
              onRelaunchAdmin={() => void handleRelaunchAdmin()}
            />
          ) : activeView === "uninstall" ? (
            <UninstallView
              isElevated={effectiveElevated}
              searchQuery={search}
              programScan={programScan}
              windowsAppsScan={windowsAppsScan}
              healthScan={healthScan}
              scanningPrograms={scanningPrograms}
              scanningWinApps={scanningWinApps}
              scanningHealth={scanningHealth}
              executingUninstall={executingUninstall}
              fixingHealth={fixingHealth}
              progress={uninstallProgress}
              lastUninstallResult={lastUninstallResult}
              lastHealthFixResult={lastHealthFixResult}
              pendingLeftovers={pendingLeftovers}
              onScanPrograms={() => void runProgramScan()}
              onScanWindowsApps={() => void runWinAppsScan()}
              onScanHealth={() => void runHealthScan()}
              onUninstallPrograms={(req) => void handleUninstallPrograms(req)}
              onUninstallWindowsApps={(req) => void handleUninstallWindowsApps(req)}
              onCleanLeftovers={handleCleanPendingLeftovers}
              onFixHealth={(issues) => void handleFixSoftwareHealth(issues)}
              onOpenLocation={(p) => void handleOpenUninstallLocation(p)}
              onRelaunchAdmin={() => void handleRelaunchAdmin()}
            />
          ) : (
            <MemoryCleanerView
              snapshot={memorySnapshot}
              stats={memoryStats}
              running={memCleanRunning}
              progress={memCleanProgress}
              result={memCleanResult}
              onRunSequence={(runTrim, runCache, runKingshiper) =>
                void handleRunMemorySequence(runTrim, runCache, runKingshiper)
              }
              onTrimSingleProcess={(pid, name) => void handleTrimSingleProcess(pid, name)}
              onClearClipboard={() => void handleClearClipboard()}
              onRestartExplorer={() => void handleRestartExplorer()}
              onRefreshSnapshot={() => void refreshMemorySnapshot(true)}
              onRelaunchAdmin={() => void handleRelaunchAdmin()}
            />
          )}

          <StatusBar
            scanning={scanning}
            cleaning={cleaning}
            scanResult={scanResult}
            lastCleanResult={lastCleanResult}
            selectedBytes={totals.selectedBytes}
            selectedCount={totals.selectedCategoryCount}
            isElevated={effectiveElevated}
            diskMaxAnalyzing={diskMaxAnalyzing}
            diskMaxRunning={diskMaxRunning}
            diskMaxState={diskMaxState}
            diskMaxProgress={diskMaxProgress}
            diskMaxResult={diskMaxResult}
            memCleanRunning={memCleanRunning}
            memorySnapshot={memorySnapshot}
            memCleanProgress={memCleanProgress}
            uninstallBusy={uninstallBusy}
            uninstallProgress={uninstallProgress}
            programScan={programScan}
            windowsAppsScan={windowsAppsScan}
            healthScan={healthScan}
            lastUninstallResult={lastUninstallResult}
            lastHealthFixResult={lastHealthFixResult}
          />
        </main>
      </div>

      <ConfirmCleanModal
        open={confirmOpen}
        categories={categories}
        itemSelection={itemSelection}
        wholeCategory={wholeCategory}
        drives={scanResult?.drives ?? systemInfo?.drives ?? []}
        vmTargetDrive={vmTargetDrive}
        isElevated={effectiveElevated}
        onSelectVmDrive={setVmTargetDrive}
        onOpenVirtualMemorySettings={() => void openVirtualMemorySettings()}
        onClose={() => setConfirmOpen(false)}
        onConfirm={() => void executeCleanNow()}
      />

      <SettingsSheet
        settings={settings}
        systemInfo={systemInfo}
        onUpdateSettings={handleUpdateSettings}
        onRelaunchAdmin={() => void handleRelaunchAdmin()}
      />

      <MenuHost />
      <TooltipHost />
      <ToastHost />
    </MotionConfig>
  );
}

export default App;
