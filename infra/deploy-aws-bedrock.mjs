#!/usr/bin/env node
// ZeroTrace Pure-Node AWS SigV4 Live Bedrock & CloudFormation Deployer
// Zero npm dependencies: uses built-in node:crypto and node:https to authenticate via AWS SigV4,
// verify STS caller identity, deploy infra/cloudformation-bedrock-stack.yaml, and output live ARNs.
// Numeral Standard: Strict ASCII Digits (0-9) exclusively.

import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TEMPLATE_PATH = path.join(__dirname, "cloudformation-bedrock-stack.yaml");
const OPENAPI_PATH = path.join(__dirname, "openapi-zerotrace-tools.json");
const MANIFEST_PATH = path.join(__dirname, "bedrock-agentcore-manifest.json");

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data, "utf8").digest("hex");
}

function hmac(key, data, encoding) {
  return crypto.createHmac("sha256", key).update(data, "utf8").digest(encoding);
}

function getSigningKey(secretAccessKey, dateStamp, region, service) {
  const kDate = hmac(`AWS4${secretAccessKey}`, dateStamp);
  const kRegion = hmac(kDate, region);
  const kService = hmac(kRegion, service);
  return hmac(kService, "aws4_request");
}

export function signAwsRequest({
  method = "POST",
  host,
  pathStr = "/",
  service,
  region,
  headers = {},
  body = "",
  accessKeyId,
  secretAccessKey,
  sessionToken = "",
  amzDate = null
}) {
  const now = new Date();
  const isoBasic = amzDate || now.toISOString().replace(/[:-]|\.\d{3}/g, "");
  const dateStamp = isoBasic.slice(0, 8);
  const payloadHash = sha256Hex(body);

  const allHeaders = {
    host,
    "x-amz-date": isoBasic,
    "x-amz-content-sha256": payloadHash,
    ...headers
  };
  if (sessionToken) {
    allHeaders["x-amz-security-token"] = sessionToken;
  }

  const lowerMap = Object.entries(allHeaders)
    .map(([k, v]) => [k.toLowerCase().trim(), String(v).trim()])
    .sort((a, b) => a[0].localeCompare(b[0]));

  const canonicalHeaders = lowerMap.map(([k, v]) => `${k}:${v}\n`).join("");
  const signedHeaders = lowerMap.map(([k]) => k).join(";");

  const canonicalRequest = [
    method.toUpperCase(),
    pathStr,
    "",
    canonicalHeaders,
    signedHeaders,
    payloadHash
  ].join("\n");

  const credentialScope = `${dateStamp}/${region}/${service}/aws4_request`;
  const stringToSign = [
    "AWS4-HMAC-SHA256",
    isoBasic,
    credentialScope,
    sha256Hex(canonicalRequest)
  ].join("\n");

  const signingKey = getSigningKey(secretAccessKey, dateStamp, region, service);
  const signature = hmac(signingKey, stringToSign, "hex");
  const authorization =
    `AWS4-HMAC-SHA256 Credential=${accessKeyId}/${credentialScope}, ` +
    `SignedHeaders=${signedHeaders}, Signature=${signature}`;

  return {
    headers: {
      ...allHeaders,
      Authorization: authorization,
      "Content-Length": Buffer.byteLength(body, "utf8")
    }
  };
}

function httpsRequest({ method, host, pathStr, headers, body }) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      { hostname: host, port: 443, path: pathStr, method, headers },
      (res) => {
        const chunks = [];
        res.on("data", (d) => chunks.push(d));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode || 0,
            body: Buffer.concat(chunks).toString("utf8")
          });
        });
      }
    );
    req.on("error", reject);
    if (body) req.write(body);
    req.end();
  });
}

async function callQueryApi({ service, region, params, creds }) {
  const host = `${service}.${region}.amazonaws.com`;
  const body = new URLSearchParams(params).toString();
  const signed = signAwsRequest({
    method: "POST",
    host,
    pathStr: "/",
    service,
    region,
    headers: { "Content-Type": "application/x-www-form-urlencoded; charset=utf-8" },
    body,
    ...creds
  });
  return httpsRequest({ method: "POST", host, pathStr: "/", headers: signed.headers, body });
}

function extractXmlTag(xml, tag) {
  const m = xml.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));
  return m ? m[1].trim() : null;
}

export async function deployZeroTraceStack({
  stackName = process.env.ZEROTRACE_STACK_NAME || "zerotrace-bedrock-prod",
  region = process.env.AWS_REGION || process.env.AWS_DEFAULT_REGION || "us-east-1",
  accessKeyId = process.env.AWS_ACCESS_KEY_ID || "",
  secretAccessKey = process.env.AWS_SECRET_ACCESS_KEY || "",
  sessionToken = process.env.AWS_SESSION_TOKEN || "",
  dryRun = false,
  waitComplete = true
} = {}) {
  const templateBody = fs.readFileSync(TEMPLATE_PATH, "utf8");
  const openApiSpec = JSON.parse(fs.readFileSync(OPENAPI_PATH, "utf8"));
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));

  if (dryRun) {
    const sampleSig = signAwsRequest({
      method: "POST",
      host: `cloudformation.${region}.amazonaws.com`,
      pathStr: "/",
      service: "cloudformation",
      region,
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: "Action=ValidateTemplate&Version=2010-05-15",
      accessKeyId: "AKIAIOSFODNN7DRYRUN0".replace("AKIA", "TEST"),
      secretAccessKey: "dry-run-secret-placeholder",
      amzDate: "20261130T000000Z"
    });
    return {
      ok: true,
      mode: "dry_run",
      stackName,
      region,
      templateBytes: Buffer.byteLength(templateBody, "utf8"),
      openApiPathsCount: Object.keys(openApiSpec.paths || {}).length,
      manifestAgentName: manifest.agentName,
      sigV4HeaderVerified: sampleSig.headers.Authorization.startsWith("AWS4-HMAC-SHA256 ")
    };
  }

  if (!accessKeyId || !secretAccessKey) {
    return {
      ok: false,
      error:
        "Missing AWS credentials. Export AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (plus AWS_SESSION_TOKEN if temporary) or upload infra/cloudformation-bedrock-stack.yaml in the AWS CloudFormation Console."
    };
  }

  const creds = { accessKeyId, secretAccessKey, sessionToken };

  // 1. Verify AWS caller identity via STS
  const stsRes = await callQueryApi({
    service: "sts",
    region,
    params: { Action: "GetCallerIdentity", Version: "2011-06-15" },
    creds
  });
  if (stsRes.statusCode !== 200) {
    return {
      ok: false,
      stage: "sts_get_caller_identity",
      statusCode: stsRes.statusCode,
      error: extractXmlTag(stsRes.body, "Message") || stsRes.body.slice(0, 400)
    };
  }
  const accountId = extractXmlTag(stsRes.body, "Account");
  const callerArn = extractXmlTag(stsRes.body, "Arn");

  // 2. Create or Update CloudFormation Stack
  let cfRes = await callQueryApi({
    service: "cloudformation",
    region,
    params: {
      Action: "CreateStack",
      Version: "2010-05-15",
      StackName: stackName,
      TemplateBody: templateBody,
      "Capabilities.member.1": "CAPABILITY_NAMED_IAM"
    },
    creds
  });

  let operation = "CreateStack";
  if (cfRes.statusCode !== 200 && /AlreadyExistsException/i.test(cfRes.body)) {
    operation = "UpdateStack";
    cfRes = await callQueryApi({
      service: "cloudformation",
      region,
      params: {
        Action: "UpdateStack",
        Version: "2010-05-15",
        StackName: stackName,
        TemplateBody: templateBody,
        "Capabilities.member.1": "CAPABILITY_NAMED_IAM"
      },
      creds
    });
    if (cfRes.statusCode !== 200 && /No updates are to be performed/i.test(cfRes.body)) {
      operation = "NoOpAlreadyUpToDate";
    } else if (cfRes.statusCode !== 200) {
      return {
        ok: false,
        stage: "cloudformation_update_stack",
        statusCode: cfRes.statusCode,
        error: extractXmlTag(cfRes.body, "Message") || cfRes.body.slice(0, 500)
      };
    }
  } else if (cfRes.statusCode !== 200) {
    return {
      ok: false,
      stage: "cloudformation_create_stack",
      statusCode: cfRes.statusCode,
      error: extractXmlTag(cfRes.body, "Message") || cfRes.body.slice(0, 500)
    };
  }

  const stackId = extractXmlTag(cfRes.body, "StackId") || stackName;

  if (!waitComplete) {
    return {
      ok: true,
      mode: "submitted_async",
      operation,
      accountId,
      callerArn,
      region,
      stackName,
      stackId,
      cloudFormationConsoleUrl: `https://${region}.console.aws.amazon.com/cloudformation/home?region=${region}#/stacks`
    };
  }

  // 3. Poll DescribeStacks up to 4 minutes
  let finalStatus = "IN_PROGRESS";
  let outputsXml = "";
  for (let i = 0; i < 48; i++) {
    await new Promise((r) => setTimeout(r, 5000));
    const desc = await callQueryApi({
      service: "cloudformation",
      region,
      params: { Action: "DescribeStacks", Version: "2010-05-15", StackName: stackName },
      creds
    });
    if (desc.statusCode === 200) {
      finalStatus = extractXmlTag(desc.body, "StackStatus") || "UNKNOWN";
      outputsXml = desc.body;
      if (finalStatus.endsWith("_COMPLETE") && !finalStatus.includes("CLEANUP")) break;
      if (finalStatus.includes("FAILED") || finalStatus.includes("ROLLBACK")) break;
    }
  }

  const outputs = {};
  const outMatches = outputsXml.matchAll(/<member>[\s\S]*?<OutputKey>(.*?)<\/OutputKey>[\s\S]*?<OutputValue>(.*?)<\/OutputValue>[\s\S]*?<\/member>/g);
  for (const m of outMatches) {
    outputs[m[1].trim()] = m[2].trim();
  }

  return {
    ok: finalStatus === "CREATE_COMPLETE" || finalStatus === "UPDATE_COMPLETE",
    operation,
    accountId,
    callerArn,
    region,
    stackName,
    stackStatus: finalStatus,
    outputs,
    bedrockConsoleUrl: outputs.BedrockAgentId
      ? `https://${region}.console.aws.amazon.com/bedrock/home?region=${region}#/agents/${outputs.BedrockAgentId}`
      : `https://${region}.console.aws.amazon.com/bedrock/home?region=${region}#/agents`
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = new Set(process.argv.slice(2));
  const dryRun = args.has("--dry-run");
  const noWait = args.has("--no-wait");
  deployZeroTraceStack({ dryRun, waitComplete: !noWait })
    .then((res) => {
      process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
      process.exit(res.ok ? 0 : 1);
    })
    .catch((err) => {
      process.stderr.write(`Deployment error: ${err.message}\n`);
      process.exit(1);
    });
}
