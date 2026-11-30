# Tecnológico Nacional de México — Campus Monclova
**Course:** Artificial Intelligence  
**Student:** Juan Diego Almaguer Tolentino | **ID:** I22050319  
**Instructor:** Homero Zertuche  
**Unit 4 — Documentary Research (English)**

---

# Artificial Neural Networks

## 1. Concept of Neural Networks
An **Artificial Neural Network (ANN)** is a computational model inspired by the structure and function of biological neural networks in the human brain. It consists of interconnected processing units called **artificial neurons** (or nodes), organized into layers:
- **Input Layer:** Receives raw feature vectors from the environment or dataset.
- **Hidden Layer(s):** Transform inputs through weighted connections, biases, and non-linear **activation functions** (such as ReLU, Sigmoid, or Tanh) to extract hierarchical representations.
- **Output Layer:** Produces predictions, classifications, or continuous values.

Mathematically, a single neuron computes:
$$y = \sigma\left(\sum_{i=1}^{n} w_i x_i + b\right)$$
where $x_i$ are inputs, $w_i$ are learnable weights, $b$ is a bias term, and $\sigma$ is a non-linear activation function. Networks learn by adjusting weights via **backpropagation** and **gradient descent** (or variants like Adam) to minimize a loss function.

---

## 2. Classification of Neural Networks

| Category | Architecture | Primary Strength |
| :--- | :--- | :--- |
| **Feedforward Neural Networks (FNN / MLP)** | Information flows strictly forward from input to output without cycles. | Tabular data classification and regression. |
| **Convolutional Neural Networks (CNN)** | Uses convolutional filters and pooling layers to capture spatial hierarchies. | Image recognition, object detection, and medical imaging. |
| **Recurrent Neural Networks (RNN / LSTM / GRU)** | Contains feedback loops and memory gates to process sequential dependencies. | Time-series forecasting, speech, and sequence modeling. |
| **Transformers** | Relies on self-attention mechanisms rather than recurrence for parallel sequence processing. | Large Language Models (LLMs), translation, and multimodal AI. |
| **Autoencoders & Generative Networks (GANs / VAEs)** | Learn compressed latent representations or generate synthetic data via adversarial/probabilistic training. | Anomaly detection, denoising, and image synthesis. |
| **Graph Neural Networks (GNN)** | Operates directly on graph-structured data (nodes and edges). | Social networks, molecular chemistry, and cybersecurity threat graphs. |

---

## 3. Fundamental Theorems of Neural Networks

1. **Perceptron Convergence Theorem (Rosenblatt, 1962):**  
   States that if a training dataset is **linearly separable**, the perceptron learning algorithm is guaranteed to converge to a separating hyperplane in a finite number of steps. Conversely, Minsky and Papert (1969) showed that single-layer perceptrons cannot solve non-linearly separable problems such as XOR, motivating multilayer networks.

2. **Universal Approximation Theorem (Cybenko, 1989; Hornik et al., 1989):**  
   States that a feedforward neural network with a **single hidden layer** containing a finite number of neurons and a non-linear, continuous, non-polynomial activation function (such as sigmoid or ReLU) can approximate any continuous function on compact subsets of $\mathbb{R}^n$ to any desired degree of accuracy. *(Note: it guarantees representational capacity, though not necessarily ease of training.)*

3. **Kolmogorov–Arnold Representation Theorem:**  
   Proves that any multivariate continuous function can be represented as a finite composition of continuous functions of a single variable and addition—providing theoretical grounding for multilayer architectures and modern Kolmogorov–Arnold Networks (KANs).

4. **No Free Lunch Theorem (Wolpert & Macready):**  
   Establishes that no single learning algorithm or neural architecture outperforms all others across every possible problem domain; architecture choice and inductive bias must match the structure of the task.

---

## 4. Current Developments
- **Foundation Models and Multimodal Transformers:** Unified architectures capable of jointly processing text, images, audio, video, and code with long-context attention windows.
- **Mixture of Experts (MoE):** Sparse neural architectures that activate only a subset of specialized sub-networks ("experts") per input token, drastically scaling capacity while controlling inference cost.
- **Neuro-Symbolic AI:** Combining deep neural networks (for unstructured perception) with symbolic expert systems and formal logic engines (for verifiable, hallucination-free reasoning).
- **Physics-Informed Neural Networks (PINNs):** Embedding differential equations and physical conservation laws directly into the loss function for scientific simulation.
- **Edge AI and Model Quantization:** Compressing neural networks (pruning, distillation, 4-bit/8-bit quantization) to run efficiently on mobile devices and embedded sensors.

---

## 5. Applications of Neural Networks
- **Computer Vision:** Autonomous driving perception, facial recognition, industrial defect inspection, and radiological tumor detection.
- **Natural Language Processing:** Conversational assistants, real-time translation, code generation, and automated document summarization.
- **Cybersecurity:** Behavioral anomaly detection, zero-day malware classification, phishing URL detection, and automated SIEM alert triage.
- **Healthcare and Bioinformatics:** Protein structure prediction (e.g., AlphaFold), drug discovery, and personalized patient risk forecasting.
- **Finance and Industry:** Real-time fraud detection, predictive equipment maintenance, demand forecasting, and energy grid optimization.
