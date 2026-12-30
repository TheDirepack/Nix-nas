import React, {useEffect, useState} from "react";
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Flex,
  Nav,
  NavItem,
  NavList,
  Page,
  PageSection,
  Spinner,
  Stack,
  StackItem,
  Title,
} from "@patternfly/react-core";
import {ErrorBoundary} from "./components/error-boundary.jsx";
import {useOverview} from "./hooks/use-overview.js";
import {useMutation} from "./hooks/use-mutation.js";
import {OverviewPage} from "./pages/overview-page.jsx";
import {ServicesPage} from "./pages/services-page.jsx";
import {ApplicationsPage} from "./pages/applications-page.jsx";
import {OperationsPage} from "./pages/operations-page.jsx";
import {AgentsPage} from "./pages/agents-page.jsx";
import {ChangesPage} from "./pages/changes-page.jsx";
import {DisksPage} from "./pages/disks-page.jsx";
import {MonitoringPage} from "./pages/monitoring-page.jsx";
import {SourcePage} from "./pages/source-page.jsx";
import {setupModel} from "./view-model.js";
import {SetupPage} from "./pages/setup-page.jsx";

const PAGES = [
  ["overview", "Overview", OverviewPage],
  ["services", "Managed services", ServicesPage],
  ["applications", "Applications", ApplicationsPage],
  ["disks", "Disks", DisksPage],
  ["monitoring", "Monitoring", MonitoringPage],
  ["operations", "Operations", OperationsPage],
  ["agents", "Agents", AgentsPage],
  ["changes", "Changes", ChangesPage],
  ["source", "Source & updates", SourcePage],
  ["setup", "First start", SetupPage],
];

function pageFromHash(hash) {
  const id = String(hash || "").replace(/^#\/?/, "");
  return PAGES.some(([known]) => known === id) ? id : "overview";
}

export default function App() {
  const {data, loading, error, lastUpdated, refresh, refreshAfterMutation} = useOverview();
  const [page, setPage] = useState(() => pageFromHash(window.location.hash));
  const [servicesOpened, setServicesOpened] = useState(page === "services");
  const {
    busy,
    error: mutationError,
    notice,
    outcomeUnknown,
    refreshError,
    mutate,
  } = useMutation(refreshAfterMutation);
  const statusError = error || refreshError;

  useEffect(() => {
    const syncFromHash = () => setPage(pageFromHash(window.location.hash));
    window.addEventListener("hashchange", syncFromHash);
    return () => window.removeEventListener("hashchange", syncFromHash);
  }, []);

  useEffect(() => {
    if (page === "services") setServicesOpened(true);
  }, [page]);

  const active = PAGES.find(([id]) => id === page) || PAGES[0];
  const ActivePage = active[2];

  // A finished setup leaves nothing to do on its page. The address keeps
  // working, and the section is listed again when a recovery is due.
  const setup = setupModel(data || {});
  const setupDone = setup.complete && setup.journal?.status !== "manual-recovery-required";
  const listSetup = page === "setup" || (!setupDone && !(loading && !data));
  const sections = PAGES.filter(([id]) => id !== "setup" || listSetup);

  return (
    <Page className="nas-page">
      <PageSection>
        <Flex
          justifyContent={{default: "justifyContentSpaceBetween"}}
          alignItems={{default: "alignItemsCenter"}}
        >
          <div>
            <Title headingLevel="h1">NixOS NAS</Title>
            <span className="nas-muted">Managed Services V2</span>
          </div>
          <Button variant="secondary" onClick={refresh} isDisabled={busy || loading}>
            Refresh
          </Button>
        </Flex>
      </PageSection>
      <PageSection>
        <Nav variant="horizontal-subnav" aria-label="NAS sections">
          <NavList className="nas-section-links">
            {sections.map(([id, label]) => (
              <NavItem
                key={id}
                itemId={id}
                href={`#/${id}`}
                isActive={page === id}
                onClick={() => setPage(id)}
              >
                {label}
              </NavItem>
            ))}
          </NavList>
        </Nav>
      </PageSection>
      <PageSection>
        <Stack hasGutter>
          {statusError ? (
            <Alert
              variant={data ? "warning" : "danger"}
              isInline
              title={data ? "Appliance status may be stale" : "Unable to load appliance status"}
            >
              {lastUpdated ? <p>Last refreshed at {lastUpdated.toLocaleTimeString()}.</p> : null}
              {statusError}
            </Alert>
          ) : null}
          {mutationError ? (
            <Alert
              variant={outcomeUnknown ? "warning" : "danger"}
              isInline
              title={outcomeUnknown ? "Operation outcome is unknown" : "Operation failed"}
            >
              {mutationError}
            </Alert>
          ) : null}
          {notice ? <Alert variant="success" isInline title={notice} /> : null}
          {data?.authentikTokenWarning ? (
            <Alert variant="warning" isInline title="Replace the Authentik API token">
              {data.authentikTokenWarning}
            </Alert>
          ) : null}
          {data && data.protectedReady === false && setup.complete ? (
            <Alert variant="info" isInline title="The NAS is locked">
              Files, applications and accounts are available after you{" "}
              <a href="/unlock/" target="_top">
                unlock the NAS
              </a>
              .
            </Alert>
          ) : null}
          {data && data.protectedReady === false && !setup.complete ? (
            <Card>
              <CardHeader>
                <CardTitle>Setup is not finished</CardTitle>
              </CardHeader>
              <CardBody>
                Files, applications and accounts are available after the{" "}
                <a href="/setup/" target="_top">
                  setup wizard
                </a>{" "}
                has completed.
              </CardBody>
            </Card>
          ) : null}
          <StackItem>
            {loading && !data ? (
              <Spinner size="xl" aria-label="Loading NAS state" />
            ) : (
              <>
                {/* The editor stays mounted, so changing pages keeps its unsaved edits. */}
                {servicesOpened ? (
                  <div hidden={page !== "services"}>
                    <ErrorBoundary>
                      <ServicesPage
                        data={data}
                        active={page === "services"}
                        mutate={mutate}
                        busy={busy}
                      />
                    </ErrorBoundary>
                  </div>
                ) : null}
                {page === "services" ? null : (
                  <ErrorBoundary key={page}>
                    <ActivePage data={data} mutate={mutate} busy={busy} />
                  </ErrorBoundary>
                )}
              </>
            )}
          </StackItem>
        </Stack>
      </PageSection>
    </Page>
  );
}
