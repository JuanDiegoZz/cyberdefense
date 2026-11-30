# Tecnológico Nacional de México — Campus Monclova
**Course:** Artificial Intelligence  
**Student:** Juan Diego Almaguer Tolentino | **ID:** I22050319  
**Instructor:** Homero Zertuche  
**Unit 3 — Documentary Research (English)**

---

# Genetic Algorithms

## 1. Concept of Genetic Algorithms
A **Genetic Algorithm (GA)** is a metaheuristic search and optimization technique inspired by the principles of natural selection and genetics, originally formalized by John Holland in the 1970s. Unlike traditional deterministic optimization methods that rely on derivatives or exhaustive search, Genetic Algorithms operate on a population of candidate solutions—called *individuals* or *chromosomes*—and iteratively evolve them toward an optimal or near-optimal solution using a **fitness function** that evaluates how well each candidate solves the target problem.

| Component | Meaning in Genetic Algorithms |
| :--- | :--- |
| **Gene** | A single variable or parameter within a candidate solution. |
| **Chromosome (Individual)** | A complete candidate solution encoded as a string, vector, or tree of genes. |
| **Population** | A collection of chromosomes evaluated simultaneously in each generation. |
| **Fitness Function** | Objective function that assigns a numerical quality score to each individual. |
| **Generation** | One complete iteration of evaluation, selection, crossover, and mutation. |

---

## 2. Evolutionary Theory
Genetic Algorithms are grounded in **Darwinian evolutionary theory** combined with **Mendelian genetics**:
- **Natural Selection ("Survival of the Fittest"):** Individuals with higher fitness scores have a higher probability of surviving and reproducing, passing their advantageous traits to the next generation.
- **Variation and Heredity:** Offspring inherit combinations of traits from their parents (recombination/crossover), while occasional random changes (mutations) introduce new genetic diversity into the population.
- **Adaptation:** Over many generations, the average fitness of the population increases as unfavorable traits are eliminated and beneficial building blocks (*schemata*) are combined.

---

## 3. Iterations and Populations
The execution of a Genetic Algorithm follows an iterative evolutionary loop:

1. **Initialization:** An initial population of $N$ individuals is generated (typically at random) to cover diverse regions of the search space.
2. **Evaluation:** Each individual is scored by the fitness function $f(x)$.
3. **Iteration (Generational Loop):** While a termination condition is not met (such as reaching a maximum number of generations, achieving a target fitness threshold, or observing fitness convergence):
   - **Parent Selection:** Fitter individuals are chosen to reproduce.
   - **Variation Operators:** Crossover and mutation produce new offspring.
   - **Replacement:** The new offspring replace some or all of the previous population (often using **elitism**, which preserves the top-performing individuals unchanged).
4. **Termination:** The best individual found across all generations is returned as the solution.

**Population size** represents a critical trade-off: too small a population leads to premature convergence on local optima, while too large a population increases computational cost per iteration.

---

## 4. Selection and Mutation

### Selection Methods
Selection determines which individuals become parents for the next generation, balancing **exploitation** (favoring the best solutions) and **exploration** (keeping diversity):
- **Roulette Wheel Selection (Fitness Proportionate):** Selection probability is proportional to each individual's fitness $p_i = \frac{f_i}{\sum_j f_j}$.
- **Tournament Selection:** A random subset of $k$ individuals is picked, and the fittest among them wins reproduction rights. Widely used due to its simplicity and tunable selection pressure.
- **Rank Selection:** Individuals are sorted by fitness and assigned selection probabilities based on rank rather than raw fitness values, preventing dominant individuals from taking over too early.

### Crossover (Recombination) and Mutation
- **Crossover:** Combines genetic material from two parents to create offspring (e.g., single-point, two-point, or uniform crossover).
- **Mutation:** Introduces small random perturbations to an individual's genes with a low probability $p_m$ (e.g., flipping a bit in binary encoding or adding Gaussian noise in real-valued encoding). Mutation prevents the population from stagnating in local optima by restoring lost genetic diversity.

---

## 5. Current Developments
Modern research extends classical Genetic Algorithms into hybrid and scalable paradigms:
- **Neuroevolution & Hyperparameter Optimization (AutoML):** Using GAs to evolve neural network topologies, weights, and training hyperparameters (e.g., NEAT, evolutionary neural architecture search).
- **Multi-Objective Evolutionary Algorithms (MOEAs):** Algorithms such as **NSGA-II** and **NSGA-III** optimize multiple conflicting objectives simultaneously by finding a Pareto-optimal front.
- **Quantum-Inspired Genetic Algorithms (QGA):** Incorporate quantum bit representations and superposition principles to accelerate search convergence on classical hardware.
- **Memetic Algorithms (Hybrid GAs):** Combine global evolutionary search with local search heuristics (such as hill climbing or gradient descent) for faster fine-tuning.

---

## 6. Applications of Genetic Algorithms
- **Scheduling and Routing:** Vehicle routing problems (VRP), airline crew scheduling, job-shop manufacturing scheduling, and university timetabling.
- **Engineering and Aerodynamic Design:** Optimizing antenna shapes, turbine blades, structural trusses, and VLSI circuit layouts.
- **Cybersecurity and Intrusion Detection:** Evolving optimal firewall rule sets, selecting relevant network traffic features, and tuning anomaly detection thresholds.
- **Finance and Economics:** Portfolio optimization, algorithmic trading strategy tuning, and credit risk modeling.
- **Robotics and Control:** Gait optimization for legged robots, path planning in dynamic environments, and PID controller tuning.
