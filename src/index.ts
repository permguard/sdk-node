// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

export { Client, type ClientOptions } from "./client";
export { Credentials } from "./credentials";
export { Refusal } from "./errors";
export { Identifier, KINDS, type Naming, Prefix, Reference } from "./identifier";
export { Resource, type ResourceType, Selector, type SelectorForm } from "./selector";
export {
  type Action,
  type Attestation,
  type Configuration,
  type Decision,
  type DecisionContext,
  type Endpoints,
  type Entity,
  type EvaluateRequest,
  type EvaluateResponse,
  type Evaluation,
  type EvaluationOptions,
  EvaluationsSemantic,
  type Evidence,
  type EvidencePosition,
  type JsonObject,
  type JsonPrimitive,
  type JsonValue,
  type PartitionInput,
  type PartitionInputs,
  type Reason,
  type ResponseSigning,
  type StoreScope,
} from "./models";
export type { CallOptions } from "./transport";
