import torch
import torch.nn as nn

def pgd_attack(model, image, label, epsilon=0.1, alpha=0.01, num_iter=40):
    """
    Applies PGD attack on a single malware image.

    Args:
        model: Trained malware classifier (e.g., ViT or CNN)
        image: Input image tensor of shape [1, 1, H, W]
        label: Ground truth label (tensor)
        epsilon: Maximum perturbation
        alpha: Step size
        num_iter: Number of iterations

    Returns:
        adversarial_image: Perturbed image (still looks similar to the original)
    """
    # Clone the image and enable gradient
    original_image = image.clone().detach()
    perturbed_image = image.clone().detach().requires_grad_(True)

    for i in range(num_iter):
        output = model(perturbed_image)
        loss = nn.CrossEntropyLoss()(output, label)
        
        model.zero_grad()
        loss.backward()

        # PGD update
        with torch.no_grad():
            grad_sign = perturbed_image.grad.sign()
            perturbed_image = perturbed_image + alpha * grad_sign
            perturbation = torch.clamp(perturbed_image - original_image, min=-epsilon, max=epsilon)
            perturbed_image = torch.clamp(original_image + perturbation, min=0, max=1).detach_()
            perturbed_image.requires_grad = True

    return perturbed_image
