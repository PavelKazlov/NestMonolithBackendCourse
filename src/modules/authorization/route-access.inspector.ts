import { Injectable, OnModuleInit } from '@nestjs/common';
import { METHOD_METADATA, PATH_METADATA } from '@nestjs/common/constants';
import { DiscoveryService, MetadataScanner } from '@nestjs/core';

import { AuditLogger } from '@/core/audit/audit-logger';
import { ReadinessRegistry } from '@/core/health/readiness.registry';
import { RouteAccessProblem, resolveRouteAccess } from './route-access';

/** Маршрут с некорректной декларацией доступа. */
export interface RouteAccessViolation {
  operation: string;
  problem: RouteAccessProblem;
}

/**
 * Проверка деклараций доступа при старте (спека 1.3, раздел 1.3.2):
 * «При старте приложение проверяет декларацию ... отсутствие всякой
 * декларации снимает readiness».
 *
 * Как это работает:
 * 1. `DiscoveryService` отдаёт все контроллеры, которые Nest нашёл во всех
 *    модулях (включая подключённые в тестах).
 * 2. `MetadataScanner` перечисляет методы прототипа; маршрутом считаем
 *    метод с метаданными `@Get/@Post/...` (`PATH_METADATA` и `METHOD_METADATA`).
 * 3. Для каждого маршрута — та же `resolveRouteAccess`, что и в guard'е.
 *
 * Что делаем с нарушениями. Процесс НЕ падает: он продолжает обслуживать
 * корректные маршруты (вход, health), а readiness-проверка `route-access`
 * отвечает `down`, и балансировщик не направит на экземпляр трафик. Каждое
 * нарушение — в журнал (`authz.route.invalid`, раздел 1.5). Если запрос всё
 * же дойдёт до такого маршрута, guard ответит 503.
 *
 * Чтобы забытая декларация не доехала до прода, e2e-тест проверяет, что в
 * настоящем AppModule нарушений ноль.
 */
@Injectable()
export class RouteAccessInspector implements OnModuleInit {
  private found: RouteAccessViolation[] = [];

  constructor(
    private readonly discovery: DiscoveryService,
    private readonly scanner: MetadataScanner,
    private readonly readiness: ReadinessRegistry,
    private readonly audit: AuditLogger,
  ) {}

  /** Нарушения, найденные при старте. */
  get violations(): readonly RouteAccessViolation[] {
    return this.found;
  }

  onModuleInit(): void {
    this.found = this.inspect();
    for (const violation of this.found) {
      this.audit.warn('authz.route.invalid', { ...violation });
    }
    this.readiness.register('route-access', () => {
      if (this.found.length > 0) {
        throw new Error(`${this.found.length} route(s) without valid access`);
      }
    });
  }

  private inspect(): RouteAccessViolation[] {
    const violations: RouteAccessViolation[] = [];
    for (const wrapper of this.discovery.getControllers()) {
      const controller = wrapper.metatype as
        | (new (...args: unknown[]) => object)
        | undefined;
      if (!controller) continue;
      const prototype = controller.prototype as Record<string, unknown>;
      for (const name of this.scanner.getAllMethodNames(prototype)) {
        const handler = prototype[name];
        if (typeof handler !== 'function' || !isRouteHandler(handler)) {
          continue;
        }
        const result = resolveRouteAccess(handler, controller);
        if (!result.ok) {
          violations.push({
            operation: `${controller.name}.${name}`,
            problem: result.problem,
          });
        }
      }
    }
    return violations;
  }
}

// eslint-disable-next-line @typescript-eslint/no-unsafe-function-type
function isRouteHandler(handler: Function): boolean {
  return (
    Reflect.getMetadata(PATH_METADATA, handler) !== undefined &&
    Reflect.getMetadata(METHOD_METADATA, handler) !== undefined
  );
}
