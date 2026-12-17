import { Injectable, Logger, OnModuleInit } from '@nestjs/common';
import { METHOD_METADATA } from '@nestjs/common/constants';
import { DiscoveryService, MetadataScanner, Reflector } from '@nestjs/core';

import { AuthAuditService } from '../auth/auth-audit.service';
import {
  AUTHZ_METADATA,
  declarationProblem,
  OperationDeclaration,
} from './operation.declaration';

@Injectable()
export class RouteDeclarationService implements OnModuleInit {
  private readonly logger = new Logger(RouteDeclarationService.name);
  private valid = true;

  constructor(
    private readonly discovery: DiscoveryService,
    private readonly metadataScanner: MetadataScanner,
    private readonly reflector: Reflector,
    private readonly audit: AuthAuditService,
  ) {}

  onModuleInit(): void {
    for (const wrapper of this.discovery.getControllers()) {
      const instance = wrapper.instance as Record<string, unknown> | null;
      if (!instance || typeof instance !== 'object') {
        continue;
      }

      const prototype = Object.getPrototypeOf(instance) as object;
      for (const methodName of this.metadataScanner.getAllMethodNames(
        prototype,
      )) {
        const handler = instance[methodName];
        if (typeof handler !== 'function') {
          continue;
        }
        if (Reflect.getMetadata(METHOD_METADATA, handler) === undefined) {
          continue;
        }

        const declaration = this.reflector.getAllAndOverride<
          OperationDeclaration | undefined
        >(AUTHZ_METADATA, [handler, instance.constructor]);
        const problem = declarationProblem(declaration);
        if (!problem) {
          continue;
        }

        this.valid = false;
        const operation = `${instance.constructor.name}.${methodName}`;
        this.logger.error(
          `Route declaration rejected for ${operation}: ${problem}`,
        );
        this.audit.log({
          event: 'route_declaration',
          result: 'invalid',
          operation,
          category: 'route_configuration',
        });
      }
    }
  }

  isValid(): boolean {
    return this.valid;
  }
}
