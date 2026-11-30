/**
 * Cyber-Defense AI — Módulos de IA Complementarios (Unidades 3 y 4)
 * - Unidad 3: Algoritmo Genético para optimización de umbrales de detección SOC
 * - Unidad 4: Red Neuronal Artificial (MLP 4-4-1) para score de anomalía neuro-simbólica
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.CyberDefenseAIModules = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Dataset sintético etiquetado de eventos de red para evaluar fitness del Algoritmo Genético
  const BENCHMARK_EVENTS = [
    { sshFails: 2, rps: 8, ports: 1, isAttack: false },
    { sshFails: 4, rps: 15, ports: 2, isAttack: false },
    { sshFails: 6, rps: 22, ports: 2, isAttack: false },
    { sshFails: 12, rps: 12, ports: 1, isAttack: true },
    { sshFails: 45, rps: 18, ports: 1, isAttack: true },
    { sshFails: 1, rps: 42, ports: 1, isAttack: true },
    { sshFails: 0, rps: 65, ports: 2, isAttack: true },
    { sshFails: 2, rps: 14, ports: 5, isAttack: true },
    { sshFails: 1, rps: 9, ports: 8, isAttack: true },
    { sshFails: 3, rps: 28, ports: 2, isAttack: false }
  ];

  function clamp(val, min, max) {
    return Math.max(min, Math.min(max, val));
  }

  function evaluateChromosomeFitness(chrom) {
    const [sshTh, rpsTh, portTh] = chrom;
    let correct = 0;

    for (const ev of BENCHMARK_EVENTS) {
      const predictedAttack =
        ev.sshFails >= sshTh || ev.rps > rpsTh || ev.ports >= portTh;
      if (predictedAttack === ev.isAttack) {
        correct += 1;
      }
    }

    // Penalización suave si los umbrales son extremos
    const accuracy = correct / BENCHMARK_EVENTS.length;
    const balanceBonus =
      (sshTh >= 8 && sshTh <= 15 ? 0.03 : 0) +
      (rpsTh >= 30 && rpsTh <= 40 ? 0.03 : 0) +
      (portTh >= 3 && portTh <= 5 ? 0.03 : 0);

    return Number(Math.min(1.0, accuracy * 0.91 + balanceBonus).toFixed(4));
  }

  /**
   * Ejecuta un Algoritmo Genético (Selección por Torneo, Cruce Uniforme, Mutación y Elitismo).
   */
  function runGeneticOptimization(options = {}) {
    const popSize = options.populationSize || 24;
    const generations = options.generations || 25;
    const mutationRate = options.mutationRate || 0.25;

    // Inicialización aleatoria de población: [sshMaxFailures, ddosMaxRps, scanMinPorts]
    let population = Array.from({ length: popSize }, () => [
      Math.floor(3 + Math.random() * 35),
      Math.floor(15 + Math.random() * 55),
      Math.floor(2 + Math.random() * 8)
    ]);

    const history = [];
    let bestOverall = { chromosome: population[0], fitness: 0 };

    for (let gen = 1; gen <= generations; gen += 1) {
      const scored = population
        .map((chrom) => ({
          chromosome: chrom,
          fitness: evaluateChromosomeFitness(chrom)
        }))
        .sort((a, b) => b.fitness - a.fitness);

      if (scored[0].fitness > bestOverall.fitness) {
        bestOverall = {
          chromosome: [...scored[0].chromosome],
          fitness: scored[0].fitness
        };
      }

      const avgFitness =
        scored.reduce((acc, item) => acc + item.fitness, 0) / scored.length;

      history.push({
        generation: gen,
        bestFitness: scored[0].fitness,
        avgFitness: Number(avgFitness.toFixed(4)),
        bestThresholds: {
          sshMaxFailures: scored[0].chromosome[0],
          ddosMaxRps: scored[0].chromosome[1],
          scanMinPorts: scored[0].chromosome[2]
        }
      });

      // Elitismo: conservar los 2 mejores
      const nextPop = [
        [...scored[0].chromosome],
        [...scored[1].chromosome]
      ];

      const tournamentSelect = () => {
        const a = scored[Math.floor(Math.random() * scored.length)];
        const b = scored[Math.floor(Math.random() * scored.length)];
        return a.fitness >= b.fitness ? a.chromosome : b.chromosome;
      };

      while (nextPop.length < popSize) {
        const p1 = tournamentSelect();
        const p2 = tournamentSelect();

        // Cruce uniforme
        const child = [
          Math.random() < 0.5 ? p1[0] : p2[0],
          Math.random() < 0.5 ? p1[1] : p2[1],
          Math.random() < 0.5 ? p1[2] : p2[2]
        ];

        // Mutación
        if (Math.random() < mutationRate) {
          child[0] = clamp(child[0] + Math.floor(Math.random() * 7 - 3), 3, 40);
        }
        if (Math.random() < mutationRate) {
          child[1] = clamp(child[1] + Math.floor(Math.random() * 11 - 5), 15, 70);
        }
        if (Math.random() < mutationRate) {
          child[2] = clamp(child[2] + Math.floor(Math.random() * 3 - 1), 2, 10);
        }

        nextPop.push(child);
      }

      population = nextPop;
    }

    return {
      bestFitness: bestOverall.fitness,
      bestThresholds: {
        sshMaxFailures: bestOverall.chromosome[0],
        ddosMaxRps: bestOverall.chromosome[1],
        scanMinPorts: bestOverall.chromosome[2]
      },
      history
    };
  }

  /**
   * Red Neuronal Artificial (MLP 4 -> 4 -> 1) con activación ReLU en capa oculta y Sigmoide en salida.
   * Evalúa un vector de 4 características normalizadas:
   *   x1: fallos de autenticación (0..1)
   *   x2: tasa de peticiones req/s (0..1)
   *   x3: escaneo de puertos (0..1)
   *   x4: señal de payload crítico SQLi/C2 (0..1)
   */
  const MLP_WEIGHTS = {
    // 4 neuronas ocultas, cada una con 4 pesos + bias
    W1: [
      [2.4, 0.8, 0.5, 1.2],
      [0.6, 2.5, 0.4, 1.0],
      [0.4, 0.5, 2.2, 0.9],
      [1.3, 1.1, 1.0, 2.8]
    ],
    b1: [-0.35, -0.35, -0.3, -0.25],
    // Capa de salida (4 pesos + bias)
    W2: [1.65, 1.55, 1.35, 1.95],
    b2: -1.45
  };

  function relu(x) {
    return x > 0 ? x : 0;
  }

  function sigmoid(x) {
    return 1 / (1 + Math.exp(-x));
  }

  function predictNeuralAnomaly(features) {
    const x = [
      clamp((features.failedAttempts || 0) / 50, 0, 1),
      clamp((features.reqPerSec || 0) / 60, 0, 1),
      clamp(
        features.hasPortScan ? 0.85 : (features.distinctPortsCount || 0) / 6,
        0,
        1
      ),
      features.hasSqlInjection || features.hasExfiltration ? 1.0 : 0.0
    ];

    const hidden = MLP_WEIGHTS.W1.map((weights, i) => {
      const sum =
        weights.reduce((acc, w, j) => acc + w * x[j], 0) + MLP_WEIGHTS.b1[i];
      return relu(sum);
    });

    const outLogit =
      MLP_WEIGHTS.W2.reduce((acc, w, i) => acc + w * hidden[i], 0) +
      MLP_WEIGHTS.b2;

    const probability = sigmoid(outLogit);
    const scorePct = Number((probability * 100).toFixed(1));

    return {
      inputVector: x.map((v) => Number(v.toFixed(2))),
      hiddenActivations: hidden.map((v) => Number(v.toFixed(2))),
      probability: Number(probability.toFixed(4)),
      scorePct,
      label:
        scorePct >= 75
          ? 'ANOMALÍA CRÍTICA'
          : scorePct >= 45
            ? 'SOSPECHOSO'
            : 'TRÁFICO NORMAL'
    };
  }

  return {
    runGeneticOptimization,
    predictNeuralAnomaly
  };
});
