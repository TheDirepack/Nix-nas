// Writes the files that Hangar's page would write for two repositories and two
// jobs, with the code of the page itself.
// usage: node hangar-fixture.cjs SHARE_DIRECTORY READY_JOB OUTPUT
const fs = require("node:fs");
const path = require("node:path");

const [share, readyJob, output] = process.argv.slice(2);
const load = (name) => require(path.join(share, "js/core", `${name}.js`));
const Config = load("config");
const Repos = load("repos");
const Schedule = load("schedule");

function write(target, text) {
  const file = path.join(output, target);
  fs.mkdirSync(path.dirname(file), {recursive: true});
  fs.writeFileSync(file, text);
}
function refuse(problems) {
  if (Array.isArray(problems) && problems.length) throw new Error(JSON.stringify(problems));
}

const repositories = [
  {id: "main", name: "Main", kind: "local", path: "/tank/vm-hangar/main"},
  {id: "offsite", name: "Offsite", kind: "rclone", remote: "offsite", prefix: "nas"},
];
for (const repository of repositories) {
  refuse(Repos.validate(repository));
  write(`repos/${repository.id}.json`, JSON.stringify(repository, null, 2));
}

const ready = JSON.parse(fs.readFileSync(readyJob, "utf8"));
const jobs = [
  {...ready, repo: "main", enabled: true},
  {...ready, id: "offsite", name: "NAS offsite", repo: "offsite", enabled: true},
];
for (const job of jobs) {
  refuse(Config.validateJob(job));
  write(`jobs/${job.id}.json`, JSON.stringify(job, null, 2));
  write(`units/${Schedule.serviceUnit(job.id)}`, Schedule.renderService(job));
  write(`units/${Schedule.timerUnit(job.id)}`, Schedule.renderTimer(job));
}
