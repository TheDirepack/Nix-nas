import React, {useCallback, useEffect, useState} from "react";
import {
  Alert,
  Button,
  Card,
  CardBody,
  CardHeader,
  CardTitle,
  Spinner,
  Title,
} from "@patternfly/react-core";
import {api, changeDisks, stopDiskTest} from "../api.js";
import {DiskChangeDialog} from "../components/disk-change-dialog.jsx";
import {StatusLabel} from "../components/status-label.jsx";
import {
  diskCapabilities,
  diskLabel,
  diskName,
  groupSafety,
  groupTitle,
  memberState,
  restText,
  taskText,
  testState,
  usableDisks,
} from "../disks-model.js";
import {message} from "../lib/format.js";

const REFRESH_MS = 30_000;

function Rest({disk}) {
  const text = restText(disk);
  return text ? <span>{text}</span> : null;
}

function GroupTable({pool, group, capabilities, busy, ask}) {
  const change = (title, request) => ask({title, request: {pool: pool.name, ...request}});
  const blocked = busy || Boolean(pool.task) || !group.layout;
  const canGrow = capabilities.grow && Boolean(group.growth);
  return (
    <section className="nas-section">
      <Title headingLevel="h4">{groupTitle(group)}</Title>
      <p>{groupSafety(group)}</p>
      <ul className="nas-disks">
        {group.members.map((member) => {
          const [level, state] = memberState(member);
          return (
            <li key={member.id}>
              <span>{member.disk ? diskLabel(member.disk) : `Disk ${member.id}`}</span>
              <Rest disk={member.disk} />
              <StatusLabel level={level}>{state}</StatusLabel>
              {member.leaving || !capabilities.replace ? null : (
                <Button
                  variant="secondary"
                  size="sm"
                  isDisabled={blocked}
                  aria-label={`Replace ${member.disk ? diskName(member.disk) : member.id}`}
                  onClick={() =>
                    change(`Replace ${member.disk ? diskName(member.disk) : "the missing disk"}`, {
                      action: "replace",
                      member: member.id,
                    })
                  }
                >
                  Replace
                </Button>
              )}
            </li>
          );
        })}
      </ul>
      {capabilities.widen || canGrow ? (
        <div className="nas-actions nas-actions--wrap">
          {capabilities.widen ? (
            <Button
              variant="secondary"
              isDisabled={blocked}
              onClick={() =>
                change(`Add a disk to ${group.name}`, {action: "widen", group: group.name})
              }
            >
              {group.layout.startsWith("raidz")
                ? "Add a disk for more space"
                : "Add a mirrored disk"}
            </Button>
          ) : null}
          {canGrow ? (
            <Button
              variant="secondary"
              isDisabled={blocked}
              onClick={() =>
                change("Use the whole size of the disks", {action: "grow", group: group.name})
              }
            >
              Use the whole size of the disks
            </Button>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}

export function DisksPage({mutate, busy}) {
  const [overview, setOverview] = useState(null);
  const [error, setError] = useState("");
  const [question, setQuestion] = useState(null);

  const load = useCallback(async () => {
    try {
      setOverview(await api(["disks"]));
      setError("");
    } catch (reason) {
      setError(message(reason));
    }
  }, []);
  useEffect(() => {
    load();
    const timer = window.setInterval(load, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [load]);

  const run = async (operation, notice) => {
    try {
      await mutate(operation, {notice});
    } finally {
      await load();
    }
  };

  if (!overview) {
    return error ? (
      <Alert variant="danger" isInline title="Unable to read the disks">
        {error}
      </Alert>
    ) : (
      <Spinner size="xl" aria-label="Loading disks" />
    );
  }
  const capabilities = diskCapabilities(overview);
  return (
    <>
      <Title headingLevel="h2">Disks</Title>
      {error ? (
        <Alert variant="warning" isInline title="This list may be old">
          {error}
        </Alert>
      ) : null}
      {overview.pools.map((pool) => (
        <Card key={pool.name}>
          <CardHeader>
            <CardTitle>
              Pool {pool.name}{" "}
              <StatusLabel level={pool.state === "ONLINE" ? "ok" : "failed"}>
                {pool.state}
              </StatusLabel>
            </CardTitle>
          </CardHeader>
          <CardBody>
            {pool.task ? <Alert variant="info" isInline title={taskText(pool)} /> : null}
            {pool.notice ? <p>{pool.notice}</p> : null}
            {pool.groups.map((group) => (
              <GroupTable
                key={group.name}
                pool={pool}
                group={group}
                capabilities={capabilities}
                busy={busy}
                ask={setQuestion}
              />
            ))}
            {capabilities.add ? (
              <Button
                variant="secondary"
                isDisabled={
                  busy || Boolean(pool.task) || pool.groups.some((group) => !group.layout)
                }
                onClick={() =>
                  setQuestion({
                    title: `Add a group of disks to ${pool.name}`,
                    request: {pool: pool.name, action: "add"},
                  })
                }
              >
                Add a group of disks
              </Button>
            ) : null}
          </CardBody>
        </Card>
      ))}
      <Card>
        <CardHeader>
          <CardTitle>Disks that no pool uses</CardTitle>
        </CardHeader>
        <CardBody>
          {overview.unused.length ? (
            <ul className="nas-disks">
              {overview.unused.map((disk) => {
                const [level, state] = testState(disk.test);
                const testing = disk.test?.state === "running";
                return (
                  <li key={disk.path}>
                    <span>
                      {diskLabel(disk)}
                      {disk.contents?.length ? ` (holds ${disk.contents.join(", ")})` : ""}
                      {disk.refusal && !testing ? ` (cannot be used: ${disk.refusal})` : ""}
                    </span>
                    <Rest disk={disk} />
                    {disk.health === "failing" ? (
                      <StatusLabel level="failed">About to fail</StatusLabel>
                    ) : null}
                    <StatusLabel level={level}>{state}</StatusLabel>
                    <Button
                      variant="secondary"
                      size="sm"
                      isDisabled={busy || (Boolean(disk.refusal) && !testing)}
                      aria-label={`${testing ? "Stop the test of" : "Erase and test"} ${diskName(disk)}`}
                      onClick={() =>
                        testing
                          ? run(() => stopDiskTest(disk.path), "The test ends.").catch(() => {})
                          : setQuestion({
                              title: `Erase and test ${diskName(disk)}`,
                              request: {action: "test", disks: [disk.path]},
                            })
                      }
                    >
                      {testing ? "Stop the test" : "Erase and test"}
                    </Button>
                  </li>
                );
              })}
            </ul>
          ) : (
            <p>Connect a new disk to see it here.</p>
          )}
        </CardBody>
      </Card>
      {question ? (
        <DiskChangeDialog
          key={question.title}
          question={question}
          disks={usableDisks(overview)}
          onClose={() => setQuestion(null)}
          onChange={(request) =>
            run(
              () => changeDisks(request),
              request.action === "test" ? "The test runs." : "The pool was changed.",
            )
          }
        />
      ) : null}
    </>
  );
}
